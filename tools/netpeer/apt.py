"""One HTTP request per slirp guestfwd connection. APT verifies Debian signatures."""
import fcntl
import hashlib
import http.client
import os
from pathlib import Path
import re
import signal
import sys
import tempfile
import time
import urllib.error
import urllib.request

SOURCE = "http://deb.debian.org/debian"
MIRROR = os.environ.get("DEBIAN_MIRROR", SOURCE).rstrip("/")
CACHE = Path(os.environ.get("DEBIAN_CACHE_DIR", Path.home() / ".cache/hk-debian")) / "apt"
LIMIT = 64 << 20


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def fetch(url):
    if not url.startswith(SOURCE + "/"):
        return 403, b""
    path = url[len(SOURCE) + 1:]
    if not re.fullmatch(r"(dists|pool)/[a-zA-Z0-9_+./~-]+", path) or ".." in path:
        return 403, b""
    url = MIRROR + "/" + path
    CACHE.mkdir(parents=True, exist_ok=True)
    dest = CACHE / hashlib.sha256(url.encode()).hexdigest()
    with dest.with_suffix(".lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if dest.exists() and time.time() - dest.stat().st_mtime < 86400:
            with dest.open("rb") as cached:
                digest = cached.read(32)
                body = cached.read(LIMIT + 1)
                if len(body) <= LIMIT and hashlib.sha256(body).digest() == digest:
                    return 200, body
        opener = urllib.request.build_opener(NoRedirect)
        with opener.open(url, timeout=30) as reply:
            body = reply.read(LIMIT + 1)
            size = int(reply.headers.get("Content-Length", len(body)))
            if reply.status != 200 or not body or len(body) != size or size > LIMIT:
                return 502, b""
        if "/by-hash/SHA256/" in path and hashlib.sha256(body).hexdigest() != path.split("/")[-1]:
            return 502, b""
        with tempfile.NamedTemporaryFile(dir=CACHE, delete=False) as tmp:
            try:
                tmp.write(hashlib.sha256(body).digest())
                tmp.write(body)
                tmp.flush()
                os.replace(tmp.name, dest)
            finally:
                Path(tmp.name).unlink(missing_ok=True)
        return 200, body


def request(stream):
    line = stream.readline(8192).split()
    if len(line) != 3 or line[0] != b"GET":
        return 400, b""
    for _ in range(100):
        if stream.readline(8192) in (b"\r\n", b"\n"):
            try:
                return fetch(line[1].decode("ascii"))
            except urllib.error.HTTPError as error:
                error.close()
                return (error.code if error.code >= 400 else 502), b""
            except (OSError, ValueError, http.client.HTTPException) as error:
                print(f"apt peer: {error}", file=sys.stderr)
                return 502, b""
    return 400, b""


if __name__ == "__main__":
    signal.alarm(90)
    code, data = request(sys.stdin.buffer)
    head = f"HTTP/1.0 {code} {http.client.responses.get(code, 'Error')}\r\n"
    head += f"Content-Length: {len(data)}\r\nConnection: close\r\n\r\n"
    sys.stdout.buffer.write(head.encode() + data)
