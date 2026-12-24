"""HTTP contract tests for dashd (DASH-1..3, DASH-6).

  python -m unittest discover -s original/tests/http -v
By default starts original/apps/dashboard/devserver.py on a free port with the demo fixtures.
Set DASH_URL=http://host:8088 (and DASH_STATE to its state dir is not needed) to
test a running C dashd instead; it must serve the fixtures from
original/apps/dashboard/fixtures/make_demo_state.py.
"""
import http.client
import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
from urllib.parse import urlsplit

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
sys.path.insert(0, os.path.join(ROOT, "original", "apps", "dashboard"))


class DashHTTP(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        url = os.environ.get("DASH_URL")
        cls.srv = None
        if url:
            u = urlsplit(url)
            cls.host, cls.port = u.hostname, u.port or 80
            return
        import devserver
        cls.tmp = tempfile.TemporaryDirectory()
        subprocess.run([sys.executable, os.path.join(ROOT, "original", "apps", "dashboard", "fixtures", "make_demo_state.py"), cls.tmp.name],
                       check=True, capture_output=True)
        with open(os.path.join(cls.tmp.name, "events_junk.jsonl"), "w") as f:
            f.write('partial line\n{"a":1}\nnot json\n{"a":2}\n')
        import http.server
        cls.srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0),
                                                  devserver.make_handler(os.path.join(ROOT, "original", "apps", "dashboard", "www"), cls.tmp.name))
        cls.host, cls.port = cls.srv.server_address
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        if cls.srv:
            cls.srv.shutdown()
            cls.srv.server_close()
            cls.tmp.cleanup()

    def req(self, method, path):
        c = http.client.HTTPConnection(self.host, self.port, timeout=5)
        c.request(method, path)
        r = c.getresponse()
        body = r.read()
        c.close()
        return r.status, dict((k.lower(), v) for k, v in r.getheaders()), body

    def test_index_and_static(self):
        s, h, b = self.req("GET", "/")
        self.assertEqual(s, 200)
        self.assertIn("text/html", h["content-type"])
        self.assertIn(b"Containment wall", b)
        for f, ct in (("app.js", "javascript"), ("style.css", "text/css")):
            s, h, _ = self.req("GET", "/" + f)
            self.assertEqual(s, 200)
            self.assertIn(ct, h["content-type"])

    def test_security_headers(self):
        _, h, _ = self.req("GET", "/api/sentinel")
        self.assertEqual(h.get("cache-control"), "no-store")
        self.assertEqual(h.get("x-content-type-options"), "nosniff")
        self.assertIn("default-src 'self'", h.get("content-security-policy", ""))

    def test_snapshot(self):
        s, _, b = self.req("GET", "/api/sentinel")
        self.assertEqual(s, 200)
        self.assertIn("by_kind", json.loads(b))

    def test_missing_snapshot_is_empty_object(self):
        s, h, b = self.req("GET", "/api/nothing_here")
        self.assertEqual((s, json.loads(b)), (200, {}))
        self.assertEqual(h.get("x-sq-missing"), "1")

    def test_events_tail(self):
        s, _, b = self.req("GET", "/api/events/containment?n=2")
        rows = json.loads(b)
        self.assertEqual(s, 200)
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[-1]["src"], "memwatchd")      # newest last

    def test_events_default_and_cap(self):
        _, _, b = self.req("GET", "/api/events/containment")
        self.assertEqual(len(json.loads(b)), 6)
        s, _, _ = self.req("GET", "/api/events/containment?n=100000")
        self.assertEqual(s, 200)

    def test_events_skip_junk_and_missing(self):
        if os.environ.get("DASH_URL"):
            self.skipTest("junk fixture only with devserver")
        _, _, b = self.req("GET", "/api/events/events_junk")
        self.assertEqual(json.loads(b), [{"a": 1}, {"a": 2}])
        _, _, b = self.req("GET", "/api/events/never_written")
        self.assertEqual(json.loads(b), [])

    def test_rejects_traversal_and_bad_names(self):
        for p in ("/../etc/passwd", "/api/../../etc/passwd", "/api/Sentinel", "/api/sentinel.json",
                  "/api/events/../x", "/%2e%2e/etc/passwd", "/api/a-b", "/secret.key", "/api/" + "a" * 33):
            s, _, _ = self.req("GET", p)
            self.assertIn(s, (400, 404), p)

    def test_bad_n(self):
        s, _, _ = self.req("GET", "/api/events/containment?n=abc")
        self.assertEqual(s, 400)

    def test_read_only(self):
        for m in ("POST", "PUT", "DELETE"):
            s, _, _ = self.req(m, "/api/sentinel")
            self.assertEqual(s, 405, m)

    def test_head(self):
        s, _, b = self.req("HEAD", "/api/sentinel")
        self.assertEqual((s, b), (200, b""))


if __name__ == "__main__":
    unittest.main()
