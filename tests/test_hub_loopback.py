"""The Hub transport must never send credentials to a proxy or redirect target."""
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
import sys
import threading
import unittest
from unittest.mock import patch
import urllib.error
import urllib.request

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "runtime/bridge-v3"))
from ff_hub import _loopback_opener


class LoopbackTests(unittest.TestCase):
    def test_only_direct_http_without_tls_initialization(self):
        with patch("urllib.request.HTTPSHandler", side_effect=AssertionError), \
                patch("urllib.request.getproxies", side_effect=AssertionError):
            opener = _loopback_opener()
        with patch("http.client.HTTPConnection.connect", side_effect=AssertionError):
            for url in ("http://example.invalid:8000/", "https://127.0.0.1:8000/", "file:///missing"):
                with self.subTest(url=url), self.assertRaises(urllib.error.URLError):
                    opener.open(url, timeout=1)

    def test_rpc_and_errors_without_redirects(self):
        visits = []

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                visits.append((self.path, self.headers.get("X-Test"), self.rfile.read(3)))
                self.send_response(int(self.path[1:]))
                self.send_header("Location", "/unexpected")
                self.end_headers()
                self.wfile.write(b"reply")

            def do_GET(self):
                visits.append(self.path)
                self.send_error(404)

        with HTTPServer(("127.0.0.1", 0), Handler) as server:
            thread = threading.Thread(target=server.serve_forever, args=(0.02,))
            thread.start()
            try:
                for code in (200, 302, 307, 400, 503):
                    request = urllib.request.Request(
                        f"http://127.0.0.1:{server.server_port}/{code}", b"rpc", {"X-Test": "local"}
                    )
                    if code == 200:
                        with _loopback_opener().open(request, timeout=2) as reply:
                            self.assertEqual(reply.read(), b"reply")
                    else:
                        with self.assertRaises(urllib.error.HTTPError) as caught:
                            _loopback_opener().open(request, timeout=2)
                        with caught.exception as error:
                            self.assertEqual(error.code, code)
                            self.assertEqual(error.read(), b"reply")
                    self.assertEqual(visits.pop(), (f"/{code}", "local", b"rpc"))
                self.assertEqual(visits, [])
            finally:
                server.shutdown()
                thread.join()
