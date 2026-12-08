"""Vercel entrypoint (Flask). Vercel detects this file, builds it as ONE function, and serves
everything in public/ from its CDN. All the real logic lives in guard/web.py."""
import os

from flask import Flask, Response, request, send_from_directory

from guard import web

app = Flask(__name__, static_folder=None)          # static files come from public/ (Vercel CDN)
app.config["MAX_CONTENT_LENGTH"] = web.MAX_BODY
PUBLIC = os.path.join(os.path.dirname(os.path.abspath(__file__)), "public")


def _call(fn, admin=True):
    req = web.Req(dict(request.headers), request.args.to_dict(), request.get_data())
    r = web.run(req, fn, admin=admin)
    out = Response(r.body, status=r.status, content_type=r.ctype)
    out.headers["Cache-Control"] = "no-store"
    out.headers["X-Content-Type-Options"] = "nosniff"
    if r.filename:
        out.headers["Content-Disposition"] = f'attachment; filename="{r.filename}"'
    return out


@app.errorhandler(413)
def too_large(_e):
    return web.json_resp(413, {"error": "Request too large."}).body, 413, {"Content-Type": "application/json"}


@app.post("/api/scan")
def scan():
    return _call(web.post_scan)


@app.get("/api/scans")
def scans():
    return _call(web.get_scans)


@app.get("/api/report")
def report():
    return _call(web.get_report)


@app.get("/api/authorizations")
def authorizations_list():
    return _call(web.get_authorizations)


@app.post("/api/authorizations")
def authorizations_create():
    return _call(web.post_authorization)


@app.get("/api/cron")
def cron():
    return _call(web.cron_job, admin=False)


@app.get("/api/health")
def health():
    return _call(web.health, admin=False)


# Local development only (on Vercel, public/ is served by the CDN before this function is reached).
@app.get("/")
def index():
    return send_from_directory(PUBLIC, "index.html")


@app.get("/<path:name>")
def static_files(name):
    return send_from_directory(PUBLIC, name)


if __name__ == "__main__":
    app.run(port=3000, debug=False)
