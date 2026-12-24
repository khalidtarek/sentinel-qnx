#!/usr/bin/env python3
"""Preview server with the same routing contract as dashd (docs/design/dashboard.md).

  python original/apps/dashboard/devserver.py [--port 8088] [--state DIR] [--www DIR]

For laptop rehearsals and UI work before the QNX/C toolchain is available.
Read-only, GET/HEAD only. The vehicle runs the C dashd, not this.
"""
import argparse
import http.server
import json
import os
import re
import sys
from urllib.parse import urlsplit, parse_qs

HERE = os.path.dirname(os.path.abspath(__file__))
NAME_RE = re.compile(r"^[a-z_]{1,32}$")
FILE_RE = re.compile(r"^[a-z0-9_-]+\.(html|js|css|svg|ico)$")
CTYPES = {"html": "text/html; charset=utf-8", "js": "text/javascript; charset=utf-8",
          "css": "text/css; charset=utf-8", "svg": "image/svg+xml", "ico": "image/x-icon",
          "json": "application/json"}
TAIL_BYTES = 256 * 1024
N_DEFAULT, N_MAX = 50, 500


def route(target):
    """Pure routing: target -> (kind, name, n) with kind in static|snapshot|events|404|400."""
    try:
        parts = urlsplit(target)
    except ValueError:
        return ("400", None, 0)
    path = parts.path
    if path == "/":
        return ("static", "index.html", 0)
    if path.startswith("/api/events/"):
        name = path[len("/api/events/"):]
        if not NAME_RE.match(name):
            return ("404", None, 0)
        n = N_DEFAULT
        q = parse_qs(parts.query).get("n")
        if q:
            if not q[0].isdigit():
                return ("400", None, 0)
            n = max(1, min(N_MAX, int(q[0])))
        return ("events", name, n)
    if path.startswith("/api/"):
        name = path[len("/api/"):]
        return ("snapshot", name, 0) if NAME_RE.match(name) else ("404", None, 0)
    name = path[1:]
    return ("static", name, 0) if FILE_RE.match(name) else ("404", None, 0)


def tail_events(path, n):
    try:
        with open(path, "rb") as f:
            f.seek(0, os.SEEK_END)
            size = f.tell()
            f.seek(max(0, size - TAIL_BYTES))
            data = f.read()
    except OSError:
        return []
    out = []
    for line in data.splitlines():
        try:
            out.append(json.loads(line))
        except ValueError:
            continue          # partial first line or junk: skip
    return out[-n:]


def make_handler(www, state):
    class H(http.server.BaseHTTPRequestHandler):
        server_version = "dashd-dev/1.0"
        protocol_version = "HTTP/1.0"

        def log_message(self, fmt, *args):
            pass

        def _send(self, code, body, ctype="application/json", extra=None):
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Security-Policy", "default-src 'self'")
            for k, v in (extra or {}).items():
                self.send_header(k, v)
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        def do_GET(self):
            kind, name, n = route(self.path)
            if kind == "static":
                p = os.path.join(www, name)
                if not os.path.isfile(p):
                    return self._send(404, b'{"error":"not found"}')
                with open(p, "rb") as f:
                    return self._send(200, f.read(), CTYPES[name.rsplit(".", 1)[1]])
            if kind == "snapshot":
                p = os.path.join(state, name + ".json")
                try:
                    with open(p, "rb") as f:
                        return self._send(200, f.read())
                except OSError:
                    return self._send(200, b"{}", extra={"X-Sq-Missing": "1"})
            if kind == "events":
                body = json.dumps(tail_events(os.path.join(state, name + ".jsonl"), n)).encode()
                return self._send(200, body)
            code = int(kind)
            self._send(code, json.dumps({"error": "bad request" if code == 400 else "not found"}).encode())

        do_HEAD = do_GET

        def _405(self):
            self._send(405, b'{"error":"read-only"}', extra={"Allow": "GET, HEAD"})

        do_POST = do_PUT = do_DELETE = do_PATCH = do_OPTIONS = _405

    return H


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--port", type=int, default=8088)
    ap.add_argument("--bind", default="127.0.0.1")
    ap.add_argument("--www", default=os.path.join(HERE, "www"))
    ap.add_argument("--state", default=os.environ.get("SQ_STATE_DIR", os.path.join(HERE, "fixtures", "state")))
    a = ap.parse_args(argv)
    srv = http.server.ThreadingHTTPServer((a.bind, a.port), make_handler(a.www, a.state))
    print(f"devserver: http://{a.bind}:{a.port}/  state={a.state}", file=sys.stderr)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
