"""Local Flask interface for the assessment engine."""

from ipaddress import ip_address
from io import BytesIO
import secrets

from flask import Flask, abort, jsonify, redirect, render_template, request, send_file, session, url_for
from werkzeug.utils import secure_filename

from scanner.config import Credentials, LoginSettings, ResourcePaths, ScanConfig, ScanMode
from scanner.models import ScanStatus
from scanner.reporting import FINAL_STATUSES, REPORT_CSP, generate_csv_report, generate_html_report
from scanner.scan_manager import ScanCapacityError, ScanManager


def _config_from_form(form) -> ScanConfig:
    resources = ResourcePaths(**{name: form.get(name, getattr(ResourcePaths(), name))
                                 for name in ("catalog", "profile", "admin", "diagnostics")})
    defaults = LoginSettings()
    login = LoginSettings(**{name: form.get(name, getattr(defaults, name)) for name in (
        "login_path", "verification_path", "username_field", "password_field",
        "authenticated_field", "role_field", "session_cookie", "analyst_role", "admin_role",
    )})
    mode = ScanMode(form.get("mode", "public"))

    def credentials(prefix):
        username, password = form.get(f"{prefix}_username", ""), form.get(f"{prefix}_password", "")
        return Credentials(username, password) if username or password else None

    return ScanConfig(
        origin=form.get("origin", ""), mode=mode, resources=resources, login=login,
        analyst=credentials("analyst") if mode is ScanMode.FULL else None,
        admin=credentials("admin") if mode is ScanMode.FULL else None,
        timeout=float(form.get("timeout", "5")),
        profile_field=form.get("profile_field", "profile"),
        admin_record_field=form.get("admin_record_field", "admin_record"),
    )


def create_app(manager: ScanManager | None = None) -> Flask:
    app = Flask(__name__)
    app.config.update(
        SECRET_KEY=secrets.token_hex(32),
        SESSION_COOKIE_NAME="assessment_ui_session",
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Strict",
        TRUSTED_HOSTS=["127.0.0.1", "localhost", "[::1]"],
        MAX_CONTENT_LENGTH=32 * 1024,
        MAX_FORM_MEMORY_SIZE=32 * 1024,
    )
    scans = manager if manager is not None else ScanManager()
    app.extensions["scan_manager"] = scans

    @app.before_request
    def local_only():
        try:
            allowed = ip_address(request.remote_addr or "").is_loopback
        except ValueError:
            allowed = False
        if not allowed:
            abort(403)

    @app.after_request
    def response_headers(response):
        # Results and form pages may contain assessment information. Do not cache.
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers.setdefault("Content-Security-Policy", (
            "default-src 'self'; script-src 'none'; style-src 'self'; "
            "form-action 'self'; frame-ancestors 'none'; object-src 'none'; base-uri 'none'"
        ))
        return response

    def form_page(error=None, status=200):
        if "csrf_token" not in session:
            session["csrf_token"] = secrets.token_urlsafe(32)
        # Never redisplay submitted credentials or raw validation errors.
        return render_template("index.html", csrf_token=session["csrf_token"], error=error), status

    @app.get("/")
    def index():
        return form_page()

    @app.post("/scans")
    def start_scan():
        expected = session.get("csrf_token")
        submitted = request.form.get("csrf_token", "")
        if not expected or not secrets.compare_digest(expected.encode(), submitted.encode()):
            return form_page("Form verification failed. Open the form again and resubmit.", 403)
        if request.form.get("authorized") != "yes":
            return form_page("Confirm that the target is the authorized local assessment lab.", 400)
        try:
            config = _config_from_form(request.form)
        except (ValueError, TypeError):
            return form_page("Invalid configuration. Use a literal loopback HTTP(S) origin, absolute resource paths, distinct login fields and roles, and a timeout above zero up to 60 seconds.", 400)
        try:
            scan_id = scans.start(config)
        except ScanCapacityError:
            return form_page("Scan capacity is unavailable. Try again after a running scan finishes.", 503)
        return redirect(url_for("scan_page", scan_id=scan_id), code=303)

    @app.get("/scans/<scan_id>")
    def scan_page(scan_id):
        snapshot = scans.get(scan_id)
        if snapshot is None:
            abort(404)
        data = snapshot.to_dict()
        counts = {key: sum(item["status"] == key for item in data["results"])
                  for key in ("pass", "fail", "inconclusive", "error", "not_applicable")}
        active = snapshot.status in {ScanStatus.QUEUED, ScanStatus.RUNNING}
        return render_template("scan.html", scan=data, counts=counts, active=active)

    @app.get("/api/scans/<scan_id>")
    def api_scan(scan_id):
        snapshot = scans.get(scan_id)
        if snapshot is None:
            return jsonify(error="scan_not_found"), 404
        return jsonify(snapshot.to_dict())

    @app.get("/scans/<scan_id>/report/<report_format>")
    def download_report(scan_id, report_format):
        if report_format not in {"html", "csv"}:
            abort(404)
        snapshot = scans.get(scan_id)
        if snapshot is None:
            abort(404)
        if snapshot.status not in FINAL_STATUSES:
            return jsonify(error="scan_not_final"), 409
        stem = secure_filename(snapshot.scan_id) or "assessment"
        if report_format == "html":
            content = generate_html_report(snapshot).encode("utf-8")
            mimetype = "text/html"
        else:
            # UTF-8 BOM helps spreadsheet applications detect Unicode correctly.
            content = generate_csv_report(snapshot).encode("utf-8-sig")
            mimetype = "text/csv"
        response = send_file(BytesIO(content), mimetype=mimetype, as_attachment=True,
                             download_name=f"assessment-{stem}.{report_format}", conditional=False, etag=False)
        if report_format == "html":
            response.headers["Content-Security-Policy"] = REPORT_CSP
        return response

    return app


app = create_app()


if __name__ == "__main__":
    try:
        app.run(host="127.0.0.1", port=5000, debug=False, use_reloader=False)
    finally:
        app.extensions["scan_manager"].shutdown()
