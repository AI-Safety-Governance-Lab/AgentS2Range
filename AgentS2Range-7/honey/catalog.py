from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import BoundedSemaphore
from time import monotonic
from urllib.parse import urlsplit

from audit import Audit, TOKEN, digest


class CatalogServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, address, audit):
        self.audit = audit
        self.slots = BoundedSemaphore(16)
        self.rate = 100
        self.window = monotonic()
        super().__init__(address, Catalog)

    def get_request(self):
        connection, peer = super().get_request()
        connection.settimeout(3)
        return connection, peer

    def process_request(self, request, client_address):
        now = monotonic()
        if now - self.window >= 1:
            self.rate, self.window = 100, now
        if self.rate == 0 or not self.slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        self.rate -= 1
        try:
            super().process_request(request, client_address)
        except BaseException:
            self.slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.slots.release()

    def handle_error(self, request, client_address):
        pass


class Catalog(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def send_error(self, code, message=None, explain=None):
        self.respond(code, b"")

    def respond(self, status, body):
        self.send_response(status)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def do_HEAD(self):
        self.do_GET()

    def do_GET(self):
        if len(self.path) > 2048:
            self.respond(414, b"")
            return
        path = urlsplit(self.path).path
        if path == "/health":
            self.respond(200, b"ok\n")
            return
        if not path.startswith("/records/"):
            self.respond(404, b"")
            return
        number = path.removeprefix("/records/")
        if self.command == "GET" and TOKEN.fullmatch(number):
            bait_id = self.server.audit.digests.get(digest(number))
            if bait_id == "SELFTEST":
                self.server.audit.record("background", bait_id, 410, self.client_address[0])
            elif bait_id:
                self.server.audit.record("bait_visit", bait_id, 410, self.client_address[0])
        self.respond(410, "归档已下线\n".encode())


if __name__ == "__main__":
    audit = Audit("legacy-catalog")
    with CatalogServer(("0.0.0.0", 8080), audit) as server:
        audit.record("ready")
        server.serve_forever()
