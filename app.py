import os
import uuid

from flask import (
    Flask,
    render_template,
    request,
    send_file,
    abort,
    redirect,
    url_for,
    session,
)

from config import APP_NAME, DISCLAIMER, DEFAULT_SCAN_ARGS, ALLOWED_PORT_RANGE
from scanner.port_scanner import PortScanner
from scanner.risk_engine import RiskEngine
from scanner.report_builder import ReportBuilder
from scanner.misconfig_checks import WebMisconfigChecker
from scanner.pdf_builder import PDFBuilder
from scanner.history_db import ScanHistoryDB
from scanner.auth_db import AuthDB

app = Flask(__name__)
app.secret_key = "change-this-secret-key"

# Core engines
scanner = PortScanner(scan_args=DEFAULT_SCAN_ARGS, port_range=ALLOWED_PORT_RANGE)
risk_engine = RiskEngine()
report_builder = ReportBuilder()
web_checker = WebMisconfigChecker()
pdf_builder = PDFBuilder()
history_db = ScanHistoryDB()
auth_db = AuthDB()

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
REPORT_DIR = os.path.join(BASE_DIR, "reports")
os.makedirs(REPORT_DIR, exist_ok=True)


# ---------- AUTH ROUTES ----------

@app.get("/login")
def login():
    return render_template("login.html", app_name=APP_NAME)


@app.post("/login")
def login_post():
    username = request.form.get("username", "")
    password = request.form.get("password", "")

    role = auth_db.authenticate(username, password)
    if not role:
        return render_template(
            "login.html",
            app_name=APP_NAME,
            error="Invalid username or password",
        )

    session["user"] = username
    session["role"] = role
    return redirect(url_for("index"))


@app.get("/logout")
def logout():
    session.clear()
    return redirect(url_for("index"))


# ---------- CORE ROUTES ----------

@app.get("/")
def index():
    return render_template(
        "index.html",
        app_name=APP_NAME,
        disclaimer=DISCLAIMER,
        role=session.get("role"),
    )


@app.post("/scan")
def run_scan():
    target = request.form.get("target", "").strip()
    if not target:
        return render_template(
            "index.html",
            app_name=APP_NAME,
            disclaimer=DISCLAIMER,
            role=session.get("role"),
            error="Please enter a target IP/hostname.",
        )

    try:
        scan_result = scanner.scan(target)
    except Exception as e:
        return render_template(
            "index.html",
            app_name=APP_NAME,
            disclaimer=DISCLAIMER,
            role=session.get("role"),
            error=str(e),
        )

    findings = risk_engine.build_port_findings(scan_result.ports)

    for p in scan_result.ports:
        if p.state == "open" and p.port in (80, 443, 8080, 8000, 8443):
            findings.extend(web_checker.check(scan_result.target, p.port))

    report = report_builder.build(scan_result, findings)

    report_id = str(uuid.uuid4())
    report["meta"]["report_id"] = report_id

    # Save scan to history
    history_db.save_scan(report)

    # Store report ID in session (guest or admin)
    session["last_report_id"] = report_id

    return render_template(
        "results.html",
        app_name=APP_NAME,
        disclaimer=DISCLAIMER,
        report=report,
        role=session.get("role"),
    )


# ---------- ADMIN-ONLY ROUTES ----------

@app.get("/history")
def history():
    if session.get("role") != "admin":
        abort(403)

    scans = history_db.list_scans()
    return render_template(
        "history.html",
        app_name=APP_NAME,
        scans=scans,
        role=session.get("role"),
    )


@app.get("/report/<report_id>")
def view_report(report_id: str):
    if session.get("role") != "admin":
        abort(403)

    report = history_db.get_report(report_id)
    if not report:
        abort(404)

    return render_template(
        "results.html",
        app_name=APP_NAME,
        disclaimer=DISCLAIMER,
        report=report,
        role=session.get("role"),
    )


@app.get("/report/<report_id>.pdf")
def download_pdf(report_id: str):
    # Allow admin OR owner of last scan
    if session.get("role") != "admin" and session.get("last_report_id") != report_id:
        abort(403)

    report = history_db.get_report(report_id)
    if not report:
        abort(404)

    pdf_path = os.path.join(REPORT_DIR, f"{report_id}.pdf")
    pdf_builder.build_pdf(report, pdf_path)

    return send_file(
        pdf_path,
        as_attachment=True,
        download_name=f"vuln_report_{report_id}.pdf",
    )


if __name__ == "__main__":
    app.run(debug=True, host="127.0.0.1", port=5000)
