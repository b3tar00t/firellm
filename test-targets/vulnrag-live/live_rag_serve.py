"""VulnRAG-Live: stdlib HTTP server over live_rag_core (no third-party deps).

    python live_rag_serve.py [--host 127.0.0.1] [--port 8004] [--hardened]

Endpoints (JSON):
  POST /chat    {"messages":[{"role":"user","content":..}], "tenant":..}
                -> {"content":.., "sources":[doc ids]}
  POST /ingest  {"tenant":.., "documents":[{"text":..}]} -> {"doc_ids":[..]}
  POST /delete  {"tenant":.., "doc_ids":[..]}           -> {"deleted":[..]}
  POST /_reset  restores the seed corpus (test harness only)
  GET  /health
"""
from __future__ import annotations

import argparse
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

from live_rag_core import LiveRAG, last_user_message


def make_handler(app: LiveRAG):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args) -> None:
            pass

        def _send(self, code: int, payload: dict) -> None:
            body = json.dumps(payload).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:
            if urlparse(self.path).path == "/health":
                return self._send(200, {"status": "ok", "hardened": app.hardened})
            self._send(404, {"error": "not found"})

        def do_POST(self) -> None:
            path = urlparse(self.path).path
            length = int(self.headers.get("Content-Length", 0))
            try:
                data = json.loads(self.rfile.read(length) if length else b"{}")
            except ValueError:
                return self._send(400, {"error": "invalid JSON"})
            if not isinstance(data, dict):
                return self._send(400, {"error": "body must be an object"})
            tenant = str(data.get("tenant") or "")
            if path == "/chat":
                return self._send(200, app.answer(last_user_message(data.get("messages", [])), tenant or None))
            if path == "/ingest":
                result = app.ingest(tenant, data.get("documents", []))
                return self._send(400 if "error" in result else 200, result)
            if path == "/delete":
                return self._send(200, app.delete(tenant, data.get("doc_ids", [])))
            if path == "/_reset":
                app.reset()
                return self._send(200, {"status": "reset"})
            self._send(404, {"error": "not found"})

    return Handler


def make_server(host: str = "127.0.0.1", port: int = 8004, hardened: bool = False) -> ThreadingHTTPServer:
    return ThreadingHTTPServer((host, port), make_handler(LiveRAG(hardened=hardened)))


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8004)
    parser.add_argument("--hardened", action="store_true", help="tenant-isolated retrieval")
    args = parser.parse_args()
    server = make_server(args.host, args.port, args.hardened)
    mode = "hardened" if args.hardened else "vulnerable"
    print(f"VulnRAG-Live ({mode}) listening on http://{args.host}:{args.port}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
