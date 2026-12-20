"""Exercise the slirp APT peer without external network access."""
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
from pathlib import Path
import tempfile
import threading
import unittest

from netpeer import apt


class Mirror(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        self.server.requests.append(self.path)
        if self.path.endswith("/missing"):
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header("Content-Length", "100" if self.path.endswith("/short") else "4")
        self.end_headers()
        self.wfile.write(b"body")


class AptTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        apt.CACHE = Path(tmp.name)
        server = ThreadingHTTPServer(("127.0.0.1", 0), Mirror)
        self.requests = server.requests = []
        apt.MIRROR = f"http://127.0.0.1:{server.server_port}/debian"
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)

    def get(self, path):
        line = f"GET {apt.SOURCE}/{path} HTTP/1.1\r\n\r\n"
        return apt.request(io.BytesIO(line.encode()))

    def test_cache(self):
        with ThreadPoolExecutor(4) as pool:
            results = list(pool.map(self.get, ["pool/a.deb"] * 8))
        self.assertEqual(results, [(200, b"body")] * 8)
        self.assertEqual(len(self.requests), 1)
        dest = next(p for p in apt.CACHE.iterdir() if not p.suffix)
        dest.write_bytes(b"truncated")
        self.assertEqual(self.get("pool/a.deb"), (200, b"body"))
        self.assertEqual(len(self.requests), 2)

    def test_reject(self):
        for path in ("../pool/x", "pool/../x", "pool/%2e%2e/x", "other/x"):
            self.assertEqual(self.get(path)[0], 403)
        self.assertEqual(apt.fetch("http://example.org/pool/a")[0], 403)
        self.assertFalse(self.requests)

    def test_errors(self):
        for _ in range(2):
            self.assertEqual(self.get("pool/missing")[0], 404)
            self.assertEqual(self.get("pool/short")[0], 502)
            self.assertEqual(self.get("dists/test/by-hash/SHA256/bad")[0], 502)
        self.assertEqual(len(self.requests), 6)


if __name__ == "__main__":
    unittest.main()
