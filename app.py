"""CyberEase v0.2 small-business security dashboard."""
import argparse
from collections import OrderedDict
from io import BytesIO
import os
from threading import Lock
import uuid
import webbrowser

from flask import Flask, abort, jsonify, render_template, request, send_file
from werkzeug.serving import make_server

from demo_site import HOST, TARGETS, serve_demo
from modules.checks import EXTENDED_HEADERS, SECURITY_HEADERS
from modules.report_generator import generate_csv, generate_json, generate_markdown, generate_pdf
from modules.scanner import ScanError, scan_target

DEFAULT_PORT = 5000
FALLBACK_PORT = 5001
APP_VERSION = "0.2"


def build_comparison(reports_items):
    latest_by_label = {}
    for report_id, res in reports_items:
        latest_by_label[res.label] = (report_id, res)
    if "Baseline" in latest_by_label and "Corrected" in latest_by_label:
        base_id, base = latest_by_label["Baseline"]
        corr_id, corr = latest_by_label["Corrected"]
        return {
            "baseline_id": base_id,
            "corrected_id": corr_id,
            "baseline_score": base.score,
            "corrected_score": corr.score,
            "baseline_findings": len(base.findings),
            "corrected_findings": len(corr.findings),
            "delta": corr.score - base.score,
            "findings_resolved": max(0, len(base.findings) - len(corr.findings)),
        }
    return None


def create_app(site):
    app = Flask(__name__)
    app.config.update(MAX_CONTENT_LENGTH=4096, TRUSTED_HOSTS=[HOST, "localhost"])
    reports = OrderedDict()
    reports_lock = Lock()
    targets = [(label, site.url(path)) for path, label in TARGETS.items()]

    def history_and_comparison():
        with reports_lock:
            items = list(reports.items())
        history = [
            {
                "id": rid,
                "label": res.label,
                "score": res.score,
                "rating": res.rating,
                "findings_count": len(res.findings),
                "scanned_at": res.scanned_at,
            }
            for rid, res in reversed(items)
        ]
        return history, build_comparison(items)

    def build_posture_matrix(result):
        if result is None:
            return []
        missing_names = {f.name for f in result.findings}
        adv_names = {a.name for a in getattr(result, "advisories", ())}
        tls_failed = any("TLS certificate" in n for n in missing_names)
        rows = []
        for header_name in SECURITY_HEADERS:
            if tls_failed:
                state, note = "Skipped", "TLS check failed"
            elif f"Missing {header_name}" in missing_names:
                state, note = "Missing", "Scoring header (-12 / -6 pts)"
            else:
                state, note = "Present", "Verified on HTTPS response"
            rows.append({"control": header_name, "kind": "Header", "state": state, "note": note})
        for header_name in EXTENDED_HEADERS:
            if tls_failed:
                state, note = "Skipped", "TLS check failed"
            elif f"Consider adding {header_name}" in adv_names:
                state, note = "Advisory", "Optional defense-in-depth"
            else:
                state, note = "Present", "Verified on HTTPS response"
            rows.append({"control": header_name, "kind": "Advisory", "state": state, "note": note})
        return rows

    def dashboard(**context):
        history, comparison = history_and_comparison()
        posture_matrix = build_posture_matrix(context.get("result"))
        return render_template(
            "index.html",
            targets=targets,
            history=history,
            comparison=comparison,
            posture_matrix=posture_matrix,
            app_version=APP_VERSION,
            **context,
        )

    @app.after_request
    def security_headers(response):
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
        )
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        response.headers["Cache-Control"] = "no-store"
        return response

    @app.get("/health")
    def health():
        with reports_lock:
            cached = len(reports)
        return jsonify({"status": "ok", "version": APP_VERSION, "cached_reports": cached})

    @app.get("/")
    def index():
        return dashboard()

    @app.get("/scan/<report_id>")
    def view_scan(report_id):
        with reports_lock:
            result = reports.get(report_id)
        if result is None:
            abort(404, "This scan is no longer in memory. Run a new classroom scan.")
        return dashboard(result=result, target=result.target, report_id=report_id)

    @app.post("/scan")
    def scan():
        origin = request.headers.get("Origin")
        if origin and origin != request.host_url.rstrip("/"):
            abort(403)
        target = request.form.get("target", "").strip()
        try:
            result = scan_target(site, target)
        except ValueError as error:
            return dashboard(error=str(error)), 400
        except ScanError as error:
            return dashboard(error=str(error), target=target), 503

        report_id = uuid.uuid4().hex
        with reports_lock:
            reports[report_id] = result
            if len(reports) > 20:
                reports.popitem(last=False)
        return dashboard(result=result, target=target, report_id=report_id)

    @app.get("/report/<report_id>.<extension>")
    def report(report_id, extension):
        with reports_lock:
            result = reports.get(report_id)
        if result is None or extension not in {"md", "pdf", "json", "csv"}:
            abort(404, "This report is unavailable. Run a new classroom scan to download it.")
        if extension == "md":
            payload, mimetype = generate_markdown(result), "text/markdown"
        elif extension == "json":
            payload, mimetype = generate_json(result), "application/json"
        elif extension == "csv":
            payload, mimetype = generate_csv(result), "text/csv"
        else:
            payload, mimetype = generate_pdf(result), "application/pdf"
        return send_file(
            BytesIO(payload), mimetype=mimetype, as_attachment=True,
            download_name=f"CyberEase_v0.1_{result.label.lower()}.{extension}",
        )

    @app.errorhandler(413)
    def oversized_request(error):
        return dashboard(error="The request was too large. Enter one bundled sample URL."), 413

    return app


def dashboard_server(app, port, allow_fallback):
    try:
        return make_server(HOST, port, app)
    except SystemExit:
        if not allow_fallback:
            raise
        print(f"Port {port} is unavailable. Trying {FALLBACK_PORT}.", flush=True)
        return make_server(HOST, FALLBACK_PORT, app)


def main():
    parser = argparse.ArgumentParser(description="Start the CyberEase classroom dashboard.")
    parser.add_argument("--no-browser", action="store_true", help="Print the URL without opening a browser.")
    args = parser.parse_args()
    configured_port = os.environ.get("CYBEREASE_PORT")
    try:
        port = int(configured_port) if configured_port is not None else DEFAULT_PORT
        if not 1 <= port <= 65535:
            raise ValueError
    except ValueError:
        parser.error("Set CYBEREASE_PORT to a number from 1 to 65535.")

    try:
        with serve_demo() as site, dashboard_server(create_app(site), port, configured_port is None) as server:
            url = f"http://{HOST}:{server.server_port}"
            print(f"CyberEase v{APP_VERSION} is running at {url}", flush=True)
            print("Keep this window open during the demo. Press Ctrl+C to stop.", flush=True)
            if not args.no_browser:
                try:
                    if not webbrowser.open(url):
                        print(f"Open {url} in your browser.", flush=True)
                except (OSError, webbrowser.Error):
                    print(f"Open {url} in your browser.", flush=True)
            server.serve_forever()
    except KeyboardInterrupt:
        print("\nCyberEase stopped.")
    except SystemExit:
        print("CyberEase could not bind its dashboard port. Choose a free CYBEREASE_PORT and retry.")
        return 1
    except (OSError, ValueError) as error:
        print(f"CyberEase could not start the classroom demo: {error}")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
