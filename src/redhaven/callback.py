"""Operator-owned callback listener for SSRF verification.

Starts a tiny HTTP listener on localhost with an unguessable token
path. If the target fetches the callback URL server-side, the hit is
proof of SSRF behaviour — observed on infrastructure the operator
owns, with no data extracted from anywhere. For remote targets the
operator can point REDHAVEN_CALLBACK_BASE at a public listener they
control; a local listener only proves anything for local/LAN targets,
and no-hit is reported as inconclusive, never as safe.
"""

from __future__ import annotations

import secrets
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class CallbackListener:
    def __init__(self) -> None:
        self.token = secrets.token_hex(8)
        self.hits: list[str] = []
        hits = self.hits
        token = self.token

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):  # noqa: N802
                if token in self.path:
                    hits.append(self.path)
                body = b"redhaven callback"
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):  # silence
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(
            target=self.server.serve_forever, daemon=True)

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}/cb/{self.token}"

    def __enter__(self) -> "CallbackListener":
        self.thread.start()
        return self

    def __exit__(self, *exc) -> None:
        self.server.shutdown()
        self.server.server_close()
