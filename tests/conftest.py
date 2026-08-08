"""Shared pytest fixtures: a local in-process HTTP server."""
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest


# Fixed shell the SPA server answers to EVERY path (the catch-all case).
SPA_SHELL = b"<div id=root></div><script src=app.js></script>"


class _SpaHandler(BaseHTTPRequestHandler):
    """Mimics a client-side-routed SPA: any path returns the same 200 shell."""

    def do_GET(self):  # noqa: N802
        body = SPA_SHELL
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format, *args):  # noqa: A002 - silence
        pass


@pytest.fixture(scope="module")
def spa_server_url():
    """Serves a catch-all SPA: 200 + identical shell body for every path."""
    srv = HTTPServer(("127.0.0.1", 0), _SpaHandler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    yield f"http://127.0.0.1:{srv.server_port}"
    srv.shutdown()