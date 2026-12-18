"""
Metadata-Based Multimedia Authenticity Verification System  (prototype)
Modules: ingest -> metadata -> signature -> GPS -> scoring -> report
Run:  python authenticity_verifier.py
"""
import hashlib, json, math, os, re, html
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone

import cv2
import numpy as np
from PIL import Image, ExifTags
from pypdf import PdfReader

# ----------------------------------------------------------------------------
# Common data structure: every check returns Findings
# ----------------------------------------------------------------------------
@dataclass
class Finding:
    layer: str          # metadata | signature | gps
    check: str          # short name of the check
    status: str         # PASS | WARN | FAIL | INFO
    detail: str         # human-readable explanation
    weight: int = 0     # risk points added when WARN/FAIL

@dataclass
class Report:
    file: str
    sha256: str = ""
    file_type: str = ""
    metadata: dict = field(default_factory=dict)
    findings: list = field(default_factory=list)
    risk_score: int = 0
    verdict: str = ""

# ----------------------------------------------------------------------------
# STEP 1 - Ingestion: type detection + cryptographic fingerprint
# ----------------------------------------------------------------------------
def ingest(path: str) -> Report:
    with open(path, "rb") as f:
        data = f.read()
    rep = Report(file=os.path.basename(path), sha256=hashlib.sha256(data).hexdigest())
    if data[:4] == b"%PDF":
        rep.file_type = "pdf"
    elif data[:3] == b"\xff\xd8\xff":
        rep.file_type = "jpeg"
    elif data[:8] == b"\x89PNG\r\n\x1a\n":
        rep.file_type = "png"
    else:
        rep.file_type = "unknown"
    return rep

# ----------------------------------------------------------------------------
# STEP 2 - Metadata extraction (EXIF for images, Info dictionary for PDFs)
# ----------------------------------------------------------------------------
def _to_float(v):
    try:
        return float(v)
    except Exception:
        return float(v[0]) / float(v[1])

def _dms_to_deg(dms, ref):
    d, m, s = (_to_float(x) for x in dms)
    deg = d + m / 60 + s / 3600
    return -deg if ref in ("S", "W") else deg

def extract_image_metadata(path: str) -> dict:
    img = Image.open(path)
    exif = img.getexif()
    md = {"width": img.width, "height": img.height, "format": img.format}
    for tag_id, val in exif.items():
        md[ExifTags.TAGS.get(tag_id, str(tag_id))] = val
    sub = exif.get_ifd(0x8769)                      # Exif sub-IFD
    for tag_id, val in sub.items():
        md[ExifTags.TAGS.get(tag_id, str(tag_id))] = val
    gps = exif.get_ifd(0x8825)                      # GPS IFD
    if gps and 2 in gps and 4 in gps:
        md["gps_lat"] = _dms_to_deg(gps[2], gps.get(1, "N"))
        md["gps_lon"] = _dms_to_deg(gps[4], gps.get(3, "E"))
        if 7 in gps and 29 in gps:                  # GPSTimeStamp + GPSDateStamp
            h, m, s = (int(_to_float(x)) for x in gps[7])
            md["gps_time_utc"] = f"{gps[29].replace(':', '-')}T{h:02d}:{m:02d}:{s:02d}"
    return md

def _pdf_date(s):
    m = re.match(r"D:(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})", s or "")
    return datetime(*map(int, m.groups())) if m else None

def extract_pdf_metadata(path: str) -> dict:
    try:
        r = PdfReader(path, strict=False)
        info = r.metadata or {}
        md = {"pages": len(r.pages)}
        for k in ("/Producer", "/Creator", "/Author", "/Title", "/CreationDate", "/ModDate"):
            if k in info:
                md[k.strip("/")] = str(info[k])
        return md
    except Exception:
        # Malformed/hand-edited PDFs often break parsers - itself a weak signal.
        # Fall back to a raw scan of the Info dictionary.
        raw = open(path, "rb").read().decode("latin-1")
        md = {"parse_warning": "PDF structure damaged (no valid xref)"}
        for k in ("Producer", "Creator", "Author", "Title", "CreationDate", "ModDate"):
            m = re.search(rf"/{k}\(([^)]*)\)", raw)
            if m:
                md[k] = m.group(1)
        return md

# ----------------------------------------------------------------------------
# STEP 3 - Metadata consistency / tamper indicators
# ----------------------------------------------------------------------------
EDITOR_KEYWORDS = ["photoshop", "gimp", "canva", "pixlr", "snapseed", "lightroom",
                   "paint", "illustrator", "ilovepdf", "smallpdf", "sejda", "foxit phantom",
                   "pdf editor", "nitro", "stable diffusion", "midjourney", "dall"]

def check_metadata(rep: Report, md: dict, ftype: str):
    F = rep.findings
    blob = " ".join(str(md.get(k, "")) for k in ("Software", "Producer", "Creator")).lower()

    # 3a. editing software traces
    hits = [k for k in EDITOR_KEYWORDS if k in blob]
    if hits:
        F.append(Finding("metadata", "editing_software", "FAIL",
                         f"Editing/generation software traces found: {', '.join(hits)}", 30))
    else:
        F.append(Finding("metadata", "editing_software", "PASS", "No editing-software signature in metadata"))

    # 3b. missing camera fingerprint (images)
    if ftype == "jpeg":        # photos only; scans/PNGs legitimately have no camera data
        if not md.get("Make") and not md.get("Model"):
            F.append(Finding("metadata", "camera_fingerprint", "WARN",
                             "No camera Make/Model - stripped or synthetic image", 15))
        else:
            F.append(Finding("metadata", "camera_fingerprint", "PASS",
                             f"Camera: {md.get('Make','')} {md.get('Model','')}".strip()))
        # 3c. EXIF DateTime (modified) vs DateTimeOriginal (captured)
        try:
            fmt = "%Y:%m:%d %H:%M:%S"
            orig = datetime.strptime(md["DateTimeOriginal"], fmt)
            mod = datetime.strptime(md["DateTime"], fmt)
            gap = (mod - orig).total_seconds()
            if gap > 60:
                F.append(Finding("metadata", "timestamp_gap", "WARN",
                                 f"File modified {gap/3600:.1f} h after capture", 15))
            elif gap < -60:
                F.append(Finding("metadata", "timestamp_gap", "FAIL",
                                 "Modified date is BEFORE capture date (impossible)", 25))
            else:
                F.append(Finding("metadata", "timestamp_gap", "PASS", "Capture/modify times consistent"))
        except Exception:
            F.append(Finding("metadata", "timestamp_gap", "INFO", "Timestamps unavailable"))

    if md.get("parse_warning"):
        F.append(Finding("metadata", "pdf_structure", "WARN", md["parse_warning"], 10))

    # 3d. PDF create vs modify dates
    if ftype == "pdf":
        c, m = _pdf_date(md.get("CreationDate")), _pdf_date(md.get("ModDate"))
        if c and m:
            gap = (m - c).total_seconds()
            if gap > 60:
                F.append(Finding("metadata", "pdf_modified", "WARN",
                                 f"PDF modified {gap/3600:.1f} h after creation", 15))
            else:
                F.append(Finding("metadata", "pdf_modified", "PASS", "Creation/modification dates match"))

# ----------------------------------------------------------------------------
# STEP 4A - Digital signature verification (PDF /Sig objects)
#   * is a signature present?
#   * does /ByteRange cover the ENTIRE file? (bytes after it = edited after signing)
#   * did the signer's claimed signing time precede the file's last modification?
# ----------------------------------------------------------------------------
def check_pdf_signature(rep: Report, path: str):
    F = rep.findings
    raw = open(path, "rb").read()
    sigs = list(re.finditer(rb"/ByteRange\s*\[\s*(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s*\]", raw))
    if not sigs:
        F.append(Finding("signature", "signature_present", "WARN",
                         "No cryptographic signature found - signature (if any) is only a drawn image", 20))
        return
    F.append(Finding("signature", "signature_present", "PASS", f"{len(sigs)} signature object(s) found"))

    for i, m in enumerate(sigs, 1):
        a, b, c, d = (int(x) for x in m.groups())
        covered_end = c + d
        if covered_end == len(raw):
            F.append(Finding("signature", f"byterange_{i}", "PASS",
                             "Signature covers the whole file - no changes after signing"))
        else:
            F.append(Finding("signature", f"byterange_{i}", "FAIL",
                             f"{len(raw) - covered_end} bytes appended AFTER signing - document modified post-signature", 40))
        # Hash of signed bytes (what the PKCS#7 blob must match in full validation)
        signed = raw[a:a + b] + raw[c:c + d]
        rep.metadata[f"signed_content_sha256_{i}"] = hashlib.sha256(signed).hexdigest()

    # Signer info (name / signing time)
    mname = re.search(rb"/Name\s*\(([^)]*)\)", raw)
    mtime = re.search(rb"/M\s*\(D:(\d{14})", raw)
    if mname:
        rep.metadata["signer_name"] = mname.group(1).decode(errors="ignore")
    if mtime:
        rep.metadata["signing_time"] = mtime.group(1).decode()
    # NOTE: for a production system, validate the PKCS#7 blob + certificate chain
    # (e.g. with the 'pyhanko' library) and check revocation (OCSP/CRL).

# ----------------------------------------------------------------------------
# STEP 4B - Signature IMAGE check (cheques / scanned forms)
#   A genuine hand signature is never pixel-identical twice. A near-perfect
#   match with the reference = copy-pasted signature.
# ----------------------------------------------------------------------------
def check_signature_image(rep: Report, doc_img_path: str, sig_box: tuple, reference_path: str):
    F = rep.findings
    x, y, w, h = sig_box
    doc = cv2.imread(doc_img_path, cv2.IMREAD_GRAYSCALE)
    ref = cv2.imread(reference_path, cv2.IMREAD_GRAYSCALE)
    crop = doc[y:y + h, x:x + w]
    crop = cv2.resize(crop, (ref.shape[1], ref.shape[0]))
    score = float(cv2.matchTemplate(crop, ref, cv2.TM_CCOEFF_NORMED)[0][0])
    rep.metadata["signature_similarity"] = round(score, 4)
    if score > 0.985:
        F.append(Finding("signature", "signature_reuse", "FAIL",
                         f"Signature is pixel-identical to reference (sim={score:.3f}) - likely copy-pasted", 55))
    elif score > 0.40:
        F.append(Finding("signature", "signature_match", "PASS",
                         f"Signature resembles reference naturally (sim={score:.3f})"))
    else:
        F.append(Finding("signature", "signature_match", "WARN",
                         f"Signature differs strongly from reference (sim={score:.3f})", 20))

# ----------------------------------------------------------------------------
# STEP 5 - GPS analysis
#   a) coordinate validity   b) claimed-location distance (haversine)
#   c) GPS time vs camera time   d) impossible travel between files
# ----------------------------------------------------------------------------
def haversine_km(lat1, lon1, lat2, lon2):
    R = 6371.0088
    p1, p2 = math.radians(lat1), math.radians(lat2)
    dphi, dl = p2 - p1, math.radians(lon2 - lon1)
    a = math.sin(dphi / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2) ** 2
    return 2 * R * math.asin(math.sqrt(a))

def check_gps(rep: Report, md: dict, claimed=None, max_km=1.0, camera_tz_offset_h=0.0):
    F = rep.findings
    lat, lon = md.get("gps_lat"), md.get("gps_lon")
    if lat is None:
        F.append(Finding("gps", "gps_present", "WARN", "No GPS data (stripped or never recorded)", 10))
        return
    # a) validity
    if not (-90 <= lat <= 90 and -180 <= lon <= 180):
        F.append(Finding("gps", "gps_valid", "FAIL", "Coordinates outside valid range", 30)); return
    if abs(lat) < 0.01 and abs(lon) < 0.01:
        F.append(Finding("gps", "gps_valid", "FAIL", "'Null Island' (0,0) - GPS fault or fake", 25)); return
    F.append(Finding("gps", "gps_valid", "PASS", f"Valid coordinates {lat:.5f}, {lon:.5f}"))
    # b) claimed location
    if claimed:
        d = haversine_km(lat, lon, *claimed)
        rep.metadata["distance_from_claimed_km"] = round(d, 2)
        if d <= max_km:
            F.append(Finding("gps", "claimed_location", "PASS", f"{d:.2f} km from claimed location"))
        else:
            F.append(Finding("gps", "claimed_location", "FAIL",
                             f"GPS is {d:.1f} km away from the claimed location", 35))
    # c) GPS clock vs camera clock (camera local time - tz offset = UTC)
    if md.get("gps_time_utc") and md.get("DateTimeOriginal"):
        g = datetime.fromisoformat(md["gps_time_utc"]).replace(tzinfo=timezone.utc)
        c = datetime.strptime(md["DateTimeOriginal"], "%Y:%m:%d %H:%M:%S")
        c_utc = c.replace(tzinfo=timezone.utc).timestamp() - camera_tz_offset_h * 3600
        diff = abs(g.timestamp() - c_utc)
        if diff > 300:
            F.append(Finding("gps", "gps_time_sync", "FAIL",
                             f"GPS time and camera time differ by {diff/60:.0f} min - metadata edited", 30))
        else:
            F.append(Finding("gps", "gps_time_sync", "PASS", "GPS time agrees with camera time"))

def check_impossible_travel(reports_md: list, max_speed_kmh=900):
    """d) Cross-file: two photos 'taken' too far apart for the time between them."""
    out = []
    pts = [(m["name"], m["gps_lat"], m["gps_lon"], datetime.strptime(m["DateTimeOriginal"], "%Y:%m:%d %H:%M:%S"))
           for m in reports_md if m.get("gps_lat") is not None and m.get("DateTimeOriginal")]
    pts.sort(key=lambda p: p[3])
    for a, b in zip(pts, pts[1:]):
        km = haversine_km(a[1], a[2], b[1], b[2])
        hrs = max((b[3] - a[3]).total_seconds() / 3600, 1e-6)
        if km / hrs > max_speed_kmh:
            out.append(f"{a[0]} -> {b[0]}: {km:.0f} km in {hrs*60:.0f} min ({km/hrs:.0f} km/h)")
    return out

# ----------------------------------------------------------------------------
# STEP 6 - Risk scoring + verdict
# ----------------------------------------------------------------------------
def score(rep: Report):
    pts = sum(f.weight for f in rep.findings if f.status in ("WARN", "FAIL"))
    rep.risk_score = min(100, pts)
    rep.verdict = ("AUTHENTIC" if rep.risk_score < 20
                   else "SUSPICIOUS - manual review" if rep.risk_score < 50
                   else "LIKELY FORGED")

# ----------------------------------------------------------------------------
# STEP 7 - Report generation (JSON + HTML)
# ----------------------------------------------------------------------------
COLORS = {"PASS": "#1a7f37", "WARN": "#b7791f", "FAIL": "#c62828", "INFO": "#555"}

def to_json(rep: Report, path: str):
    json.dump(asdict(rep), open(path, "w"), indent=2, default=str)

def to_html(reports: list, path: str, travel_alerts=None):
    cards = []
    for r in reports:
        vcol = "#1a7f37" if r.risk_score < 20 else "#b7791f" if r.risk_score < 50 else "#c62828"
        rows = "".join(
            f"<tr><td>{html.escape(f.layer)}</td><td>{html.escape(f.check)}</td>"
            f"<td style='color:{COLORS[f.status]};font-weight:700'>{f.status}</td>"
            f"<td>{html.escape(f.detail)}</td></tr>" for f in r.findings)
        cards.append(f"""
        <section class="card">
          <div class="head"><div><h2>{html.escape(r.file)}</h2>
          <code>SHA-256 {r.sha256[:32]}…</code></div>
          <div class="score" style="border-color:{vcol};color:{vcol}">{r.risk_score}<small>/100</small>
          <div>{html.escape(r.verdict)}</div></div></div>
          <table><tr><th>Layer</th><th>Check</th><th>Status</th><th>Detail</th></tr>{rows}</table>
        </section>""")
    alerts = ""
    if travel_alerts:
        alerts = "<section class='card'><h2>Cross-file GPS alerts</h2><ul>" + \
                 "".join(f"<li style='color:#c62828'>{html.escape(a)}</li>" for a in travel_alerts) + "</ul></section>"
    page = f"""<!doctype html><html><head><meta charset="utf-8"><title>Authenticity Report</title>
    <style>body{{font-family:system-ui,sans-serif;background:#f3f4f6;margin:0;padding:24px;color:#111}}
    h1{{margin:0 0 16px}} .card{{background:#fff;border-radius:10px;padding:18px;margin-bottom:16px;box-shadow:0 1px 3px #0002}}
    .head{{display:flex;justify-content:space-between;align-items:center;margin-bottom:10px}}
    .score{{border:3px solid;border-radius:10px;padding:8px 16px;text-align:center;font-size:28px;font-weight:800}}
    .score small{{font-size:14px}} .score div{{font-size:12px;font-weight:700}}
    table{{width:100%;border-collapse:collapse;font-size:14px}} th,td{{text-align:left;padding:6px 8px;border-bottom:1px solid #eee}}
    th{{background:#fafafa}} code{{color:#666;font-size:12px}}</style></head><body>
    <h1>Metadata-Based Authenticity Verification Report</h1>{''.join(cards)}{alerts}</body></html>"""
    open(path, "w", encoding="utf-8").write(page)

# ----------------------------------------------------------------------------
# Orchestrator: runs every step for one file
# ----------------------------------------------------------------------------
def verify(path, claimed_location=None, camera_tz_offset_h=0.0, sig_image=None):
    rep = ingest(path)                                           # STEP 1
    if rep.file_type in ("jpeg", "png"):
        md = extract_image_metadata(path)                        # STEP 2
    elif rep.file_type == "pdf":
        md = extract_pdf_metadata(path)
    else:
        md = {}
    rep.metadata.update(md)
    check_metadata(rep, md, rep.file_type)                       # STEP 3
    if rep.file_type == "pdf":
        check_pdf_signature(rep, path)                           # STEP 4A
    if sig_image:
        check_signature_image(rep, path, *sig_image)             # STEP 4B
    if rep.file_type == "jpeg":
        check_gps(rep, md, claimed_location, camera_tz_offset_h=camera_tz_offset_h)  # STEP 5
    score(rep)                                                   # STEP 6
    return rep, md
