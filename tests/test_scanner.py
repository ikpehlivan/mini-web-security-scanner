import os
import sys
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import scanner


# A tiny server that is wrong on purpose, so the scanner has something to find.
# Nothing here mirrors a real site - it exists only for these tests.
class VulnHandler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, code, body, headers=None, cookie=False):
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        if cookie:
            self.send_header("Set-Cookie", "sid=abc123; Path=/")  # no flags on purpose
        self.end_headers()
        self.wfile.write(body.encode())

    def do_GET(self):
        u = urlparse(self.path)
        q = {k: v[0] for k, v in parse_qs(u.query, keep_blank_values=True).items()}
        origin = self.headers.get("Origin")

        if u.path == "/.env":
            return self._send(200, "SECRET_KEY=fake-test-value\nDB_PASS=notreal")
        if u.path.startswith("/.") or u.path in ("/robots.txt", "/server-status"):
            return self._send(404, "nope")

        nxt = q.get("next", "")
        if nxt.startswith("http://") or nxt.startswith("https://") or nxt.startswith("//"):
            return self._send(302, "", {"Location": nxt})

        if origin == "https://evil.example":
            return self._send(200, "ok", {
                "Access-Control-Allow-Origin": origin,
                "Access-Control-Allow-Credentials": "true"})

        # a value ending in a lone quote produces a database error (error-based SQLi).
        # keyed on endswith so it does not swallow the XSS probe (which also has a quote).
        if any(v.endswith("'") for v in q.values()):
            return self._send(200, "You have an error in your SQL syntax; MySQL server")

        # reflect q straight into the page (reflected XSS)
        body = "<html><body>hello %s</body></html>" % q.get("q", "")
        return self._send(200, body, cookie=True)


class ScannerAgainstVulnServer(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = ThreadingHTTPServer(("127.0.0.1", 0), VulnHandler)
        cls.port = cls.srv.server_address[1]
        cls.t = threading.Thread(target=cls.srv.serve_forever, daemon=True)
        cls.t.start()
        base = "http://127.0.0.1:%d/app?q=1&next=/home" % cls.port
        cls.issues = scanner.scan(base)

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()

    def kinds(self):
        return {i.kind for i in self.issues}

    def find(self, kind):
        return [i for i in self.issues if i.kind == kind]

    def test_reflected_xss(self):
        xss = self.find("xss")
        self.assertTrue(xss)
        self.assertEqual(xss[0].severity, "high")

    def test_sqli(self):
        self.assertTrue(self.find("sqli"))
        self.assertEqual(self.find("sqli")[0].severity, "high")

    def test_open_redirect(self):
        orr = self.find("open-redirect")
        self.assertTrue(orr)
        self.assertIn("evil.example", orr[0].evidence)

    def test_cors(self):
        cors = self.find("cors")
        self.assertTrue(cors)
        self.assertEqual(cors[0].severity, "high")

    def test_exposed_env(self):
        exp = [i for i in self.find("exposure") if ".env" in i.title]
        self.assertTrue(exp)
        self.assertEqual(exp[0].severity, "high")

    def test_missing_security_headers(self):
        self.assertTrue(self.find("headers"))

    def test_cookie_flags(self):
        self.assertTrue(self.find("cookie"))


class HelpersAndSafeServer(unittest.TestCase):
    def test_normalize_adds_scheme_and_path(self):
        self.assertEqual(scanner.normalize("example.com"), "http://example.com/")

    def test_with_param_replaces(self):
        out = scanner.with_param("http://h/p?a=1&b=2", "a", "x")
        self.assertIn("a=x", out)
        self.assertIn("b=2", out)

    def test_context_detection(self):
        body = "<script>var x='zqx9';</script>"
        self.assertEqual(scanner._context_of(body, "zqx9"), "inside <script>")

    def test_clean_server_has_no_high(self):
        # a server that sets headers and does not reflect should stay quiet-ish
        class Clean(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                if urlparse(self.path).path != "/":
                    self.send_response(404)
                    self.end_headers()
                    self.wfile.write(b"not found")
                    return
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Security-Policy", "default-src 'self'")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("X-Frame-Options", "DENY")
                self.send_header("Referrer-Policy", "no-referrer")
                self.end_headers()
                self.wfile.write(b"<html>static</html>")

        srv = ThreadingHTTPServer(("127.0.0.1", 0), Clean)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            issues = scanner.scan("http://127.0.0.1:%d/" % srv.server_address[1])
        finally:
            srv.shutdown()
        self.assertFalse([i for i in issues if i.severity == "high"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
