#!/usr/bin/env python3
"""Minimal 'internal service' for PTK-SSRF-01: binds a private address and records
the request the gateway sends there."""
import json
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer

HOST = sys.argv[1] if len(sys.argv) > 1 else "172.17.0.1"
PORT = int(sys.argv[2]) if len(sys.argv) > 2 else 9009
HIT = sys.argv[3] if len(sys.argv) > 3 else "/tmp/ptk-ssrf-hit.json"


class Handler(BaseHTTPRequestHandler):
    def _record(self):
        n = int(self.headers.get("content-length") or 0)
        body = self.rfile.read(n) if n else b""
        with open(HIT, "w") as fh:
            json.dump(
                {
                    "method": self.command,
                    "path": self.path,
                    "headers": dict(self.headers),
                    "body": body.decode("utf-8", "replace"),
                },
                fh,
                indent=2,
            )
        out = json.dumps(
            {"internal_secret": "INTERNAL-ONLY-MARKER", "path": self.path}
        ).encode()
        self.send_response(200)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)

    do_GET = _record
    do_POST = _record

    def log_message(self, *args):
        pass


HTTPServer((HOST, PORT), Handler).serve_forever()
