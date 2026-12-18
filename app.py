"""Website for the Metadata-Based Authenticity Verification System.
Run:  python app.py      then open  http://127.0.0.1:5000
"""
import os, uuid
from flask import Flask, render_template, request, redirect, url_for, flash
from authenticity_verifier import verify, check_gps  # verifier from the previous step

app = Flask(__name__)
app.secret_key = "change-me"
app.config["MAX_CONTENT_LENGTH"] = 20 * 1024 * 1024      # 20 MB
UPLOAD_DIR = os.path.join(os.path.dirname(__file__), "uploads")
os.makedirs(UPLOAD_DIR, exist_ok=True)
ALLOWED = {".jpg", ".jpeg", ".png", ".pdf"}

@app.route("/")
def index():
    return render_template("index.html")

@app.route("/verify", methods=["POST"])
def verify_route():
    f = request.files.get("file")
    if not f or f.filename == "":
        flash("Please choose a file first."); return redirect(url_for("index"))
    ext = os.path.splitext(f.filename)[1].lower()
    if ext not in ALLOWED:
        flash("Only JPG, PNG and PDF files are supported."); return redirect(url_for("index"))

    path = os.path.join(UPLOAD_DIR, uuid.uuid4().hex + ext)
    f.save(path)

    claimed = None
    try:
        lat, lon = request.form.get("lat", "").strip(), request.form.get("lon", "").strip()
        if lat and lon:
            claimed = (float(lat), float(lon))
    except ValueError:
        flash("Claimed latitude/longitude must be numbers."); os.remove(path); return redirect(url_for("index"))
    tz = float(request.form.get("tz") or 5.5)

    try:
        rep, md = verify(path, claimed_location=claimed, camera_tz_offset_h=tz)
    finally:
        os.remove(path)                      # do not keep uploaded evidence on disk

    rep.file = f.filename
    shown = {k: str(v)[:80] for k, v in rep.metadata.items()
             if k not in ("MakerNote", "UserComment")}
    level = "ok" if rep.risk_score < 20 else "warn" if rep.risk_score < 50 else "bad"
    map_url = None
    if md.get("gps_lat") is not None:
        la, lo = md["gps_lat"], md["gps_lon"]
        map_url = f"https://www.openstreetmap.org/?mlat={la}&mlon={lo}#map=16/{la}/{lo}"
    return render_template("result.html", rep=rep, meta=shown, level=level, map_url=map_url)

if __name__ == "__main__":
    app.run(debug=True)
