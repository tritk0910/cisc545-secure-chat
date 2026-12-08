"""Minimal /whoami stub shared by the audit repro scripts (mimics index.php)."""
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

TOKENS = {"alice_1": "alice", "bob_1": "bob", "carol_1": "carol", "dave_1": "dave",
          "mallory_1": "mallory"}


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        auth = self.headers.get("Authorization", "")
        tok = auth[7:].strip() if auth.startswith("Bearer ") else ""
        if not tok:
            code, body = 401, {"error": "Missing token"}
        elif tok in TOKENS:
            code, body = 200, {"username": TOKENS[tok]}
        else:
            code, body = 401, {"error": "Invalid token"}
        data = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


def start():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return "http://127.0.0.1:%d" % srv.server_address[1]
