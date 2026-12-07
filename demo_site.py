"""Run the fictional storefront on private HTTP and HTTPS loopback ports."""
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import ssl
from threading import Thread

import trustme

HOST = "127.0.0.1"
SAMPLE_PAGE = Path(__file__).resolve().parent / "demo" / "sample.html"
TARGETS = {"/baseline": "Baseline", "/corrected": "Corrected"}


@dataclass(frozen=True)
class DemoSite:
    http_port: int
    https_port: int
    client_tls: ssl.SSLContext

    def url(self, path, *, secure=False):
        scheme = "https" if secure else "http"
        port = self.https_port if secure else self.http_port
        return f"{scheme}://{HOST}:{port}{path}"


def make_handler(page, https_port, *, secure):
    class SampleHandler(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path not in TARGETS:
                self.send_error(404)
                return

            corrected = self.path == "/corrected"
            if corrected and not secure:
                self.send_response(308)
                self.send_header("Location", f"https://{HOST}:{https_port}{self.path}")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return

            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(page)))
            if corrected:
                self.send_header("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'")
                self.send_header("Strict-Transport-Security", "max-age=31536000")
                self.send_header("X-Frame-Options", "DENY")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("Set-Cookie", "demo_session=fictional; Path=/; Secure; HttpOnly; SameSite=Lax")
            else:
                self.send_header("Set-Cookie", "demo_session=fictional; Path=/")
            self.end_headers()
            self.wfile.write(page)

        def version_string(self):
            return "CyberEase Demo"

        def log_message(self, format, *args):
            pass

    return SampleHandler


def start_server(server, stack):
    Thread(target=server.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True).start()
    stack.callback(server.shutdown)


@contextmanager
def serve_demo():
    page = SAMPLE_PAGE.read_bytes()
    # Trust the ephemeral classroom CA in this client only.
    ca = trustme.CA()
    certificate = ca.issue_cert(HOST)
    server_tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    certificate.configure_cert(server_tls)
    client_tls = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ca.configure_trust(client_tls)

    with ExitStack() as stack:
        https = stack.enter_context(ThreadingHTTPServer((HOST, 0), BaseHTTPRequestHandler))
        https.RequestHandlerClass = make_handler(page, https.server_port, secure=True)
        https.socket = server_tls.wrap_socket(https.socket, server_side=True)
        http = stack.enter_context(ThreadingHTTPServer(
            (HOST, 0), make_handler(page, https.server_port, secure=False)
        ))
        start_server(https, stack)
        start_server(http, stack)
        yield DemoSite(http.server_port, https.server_port, client_tls)
