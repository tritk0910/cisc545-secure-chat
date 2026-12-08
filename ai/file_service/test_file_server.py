"""Local tests for file_server.py (no VM, no PostgreSQL needed).

- /whoami is a small stub HTTP server that mimics index.php.
- The DB is replaced by InMemoryStore (same methods as PostgresStore).
- Storage lives in a tempfile.TemporaryDirectory.

Run:  python -m unittest -v test_file_server.py
"""

import hashlib
import http.server
import json
import os
import socket
import tempfile
import threading
import time
import unittest

import file_server

TOKENS = {"alice_1700000000": "alice", "bob_1700000001": "bob"}
ALICE = "alice_1700000000"
BOB = "bob_1700000001"


class StubWhoami(http.server.BaseHTTPRequestHandler):
    """Mimics GET /whoami of the PHP cloud API."""

    def do_GET(self):
        if self.path != "/whoami":
            return self._reply(404, {"error": "Invalid endpoint"})
        auth = self.headers.get("Authorization", "")
        token = auth[len("Bearer "):].strip() if auth.startswith("Bearer ") else ""
        if not token:
            return self._reply(401, {"error": "Missing token"})
        if token not in TOKENS:
            return self._reply(401, {"error": "Invalid token"})
        return self._reply(200, {"username": TOKENS[token]})

    def _reply(self, code, data):
        body = json.dumps(data).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


class InMemoryStore:
    """Stand-in for PostgresStore."""

    def __init__(self):
        self.rows = []
        self.lock = threading.Lock()

    def add_file(self, owner, filename, size, stored_path):
        with self.lock:
            file_id = len(self.rows) + 1
            self.rows.append({"id": file_id, "owner": owner, "filename": filename,
                              "size": size, "stored_path": stored_path})
            return file_id

    def list_files(self):
        with self.lock:
            return [{"filename": r["filename"], "size": r["size"], "owner": r["owner"]}
                    for r in self.rows]


class Client:
    """Minimal client that speaks the protocol and keeps leftover bytes."""

    def __init__(self, port):
        self.sock = socket.create_connection(("127.0.0.1", port), timeout=5)
        self.buf = b""

    def close(self):
        self.sock.close()

    def send_header(self, obj):
        self.sock.sendall((json.dumps(obj) + "\n").encode("utf-8"))

    def read_line(self):
        while b"\n" not in self.buf:
            chunk = self.sock.recv(4096)
            if not chunk:
                return None
            self.buf += chunk
        line, self.buf = self.buf.split(b"\n", 1)
        return json.loads(line)

    def read_exact(self, n):
        while len(self.buf) < n:
            chunk = self.sock.recv(65536)
            if not chunk:
                raise ConnectionError("closed after %d of %d bytes" % (len(self.buf), n))
            self.buf += chunk
        data, self.buf = self.buf[:n], self.buf[n:]
        return data

    def is_closed(self):
        try:
            return self.sock.recv(1) == b""
        except (ConnectionError, OSError):
            return True

    def upload(self, token, filename, data):
        self.send_header({"type": "UPLOAD", "token": token, "filename": filename, "size": len(data)})
        self.sock.sendall(data)
        return self.read_line()

    def download(self, token, filename):
        self.send_header({"type": "DOWNLOAD", "token": token, "filename": filename})
        resp = self.read_line()
        if resp and resp.get("ok"):
            return resp, self.read_exact(resp["size"])
        return resp, None

    def list(self, token):
        self.send_header({"type": "LIST", "token": token})
        return self.read_line()


def sha(data):
    return hashlib.sha256(data).hexdigest()


class FileServerTest(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.api = http.server.ThreadingHTTPServer(("127.0.0.1", 0), StubWhoami)
        threading.Thread(target=cls.api.serve_forever, daemon=True).start()
        cls.api_url = "http://127.0.0.1:%d" % cls.api.server_address[1]

    @classmethod
    def tearDownClass(cls):
        cls.api.shutdown()
        cls.api.server_close()

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = self.tmp.name
        self.storage = os.path.join(self.root, "storage")
        self.store = InMemoryStore()
        self.server = self.start_server(self.api_url)
        self.clients = []

    def tearDown(self):
        for c in self.clients:
            c.close()
        self.server.shutdown()
        self.server.server_close()
        self.tmp.cleanup()

    def start_server(self, api_url):
        server = file_server.FileServer(("127.0.0.1", 0), self.storage, self.store, api_url, 2.0)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        return server

    def client(self, server=None):
        c = Client((server or self.server).server_address[1])
        self.clients.append(c)
        return c

    # -- auth ----------------------------------------------------------------

    def test_list_invalid_token(self):
        c = self.client()
        self.assertEqual(c.list("alice_123"), {"ok": False, "error": "invalid token"})
        # Connection stays open for non-upload requests.
        self.assertEqual(c.list(ALICE), {"ok": True, "files": []})

    def test_missing_token(self):
        c = self.client()
        c.send_header({"type": "LIST"})
        self.assertEqual(c.read_line(), {"ok": False, "error": "invalid token"})

    def test_upload_invalid_token_closes_connection(self):
        c = self.client()
        resp = c.upload("nope", "a.txt", b"x" * 100)
        self.assertEqual(resp, {"ok": False, "error": "invalid token"})
        self.assertTrue(c.is_closed())
        self.assertFalse(os.path.exists(os.path.join(self.storage, "a.txt")))
        self.assertEqual(self.store.rows, [])

    def test_api_down_means_invalid_token(self):
        # Grab a free port and close it so nothing is listening there.
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        dead_url = "http://127.0.0.1:%d" % s.getsockname()[1]
        s.close()
        server = self.start_server(dead_url)
        try:
            c = self.client(server)
            self.assertEqual(c.list(ALICE), {"ok": False, "error": "invalid token"})
        finally:
            server.shutdown()
            server.server_close()

    # -- framing -------------------------------------------------------------

    def test_upload_download_binary_roundtrip(self):
        data = bytes(range(256)) * 1000 + os.urandom(300_000)  # ~556 KB, all byte values
        c = self.client()
        resp = c.upload(ALICE, "blob.bin", data)
        self.assertEqual(resp, {"ok": True, "id": 1})
        with open(os.path.join(self.storage, "blob.bin"), "rb") as f:
            self.assertEqual(sha(f.read()), sha(data))
        resp, got = c.download(ALICE, "blob.bin")
        self.assertEqual(resp, {"ok": True, "size": len(data)})
        self.assertEqual(sha(got), sha(data))
        self.assertEqual(self.store.rows[0]["owner"], "alice")
        self.assertEqual(self.store.rows[0]["size"], len(data))

    def test_body_split_across_sends(self):
        data = b"hello framing, this arrives in two pieces"
        c = self.client()
        c.send_header({"type": "UPLOAD", "token": ALICE, "filename": "split.txt", "size": len(data)})
        c.sock.sendall(data[:10])
        time.sleep(1)
        c.sock.sendall(data[10:])
        self.assertTrue(c.read_line()["ok"])
        with open(os.path.join(self.storage, "split.txt"), "rb") as f:
            self.assertEqual(f.read(), data)

    def test_header_and_body_in_one_packet_then_next_request(self):
        data = b"ABC\nDEF\n"  # body contains newlines on purpose
        hdr = json.dumps({"type": "UPLOAD", "token": ALICE, "filename": "glued.txt",
                          "size": len(data)}).encode("utf-8") + b"\n"
        nxt = json.dumps({"type": "LIST", "token": ALICE}).encode("utf-8") + b"\n"
        c = self.client()
        c.sock.sendall(hdr + data + nxt)  # three things in one send
        self.assertEqual(c.read_line(), {"ok": True, "id": 1})
        self.assertEqual(c.read_line(), {"ok": True, "files": [
            {"filename": "glued.txt", "size": len(data), "owner": "alice"}]})

    def test_multiple_requests_one_connection(self):
        c = self.client()
        for i in range(5):
            self.assertTrue(c.upload(ALICE, "f%d.txt" % i, b"x" * i)["ok"])
        files = c.list(ALICE)["files"]
        self.assertEqual([f["filename"] for f in files], ["f%d.txt" % i for i in range(5)])
        resp, got = c.download(ALICE, "f3.txt")
        self.assertEqual(got, b"xxx")

    def test_zero_byte_upload(self):
        c = self.client()
        self.assertTrue(c.upload(ALICE, "empty.txt", b"")["ok"])
        resp, got = c.download(ALICE, "empty.txt")
        self.assertEqual((resp, got), ({"ok": True, "size": 0}, b""))

    def test_disconnect_mid_upload(self):
        c = self.client()
        c.send_header({"type": "UPLOAD", "token": ALICE, "filename": "half.txt", "size": 1000})
        c.sock.sendall(b"y" * 400)
        c.close()
        self.clients.remove(c)
        # Wait for the handler thread to notice EOF.
        deadline = time.time() + 3
        path = os.path.join(self.storage, "half.txt")
        while os.path.exists(path) and time.time() < deadline:
            time.sleep(0.05)
        self.assertFalse(os.path.exists(path))
        self.assertEqual(self.store.rows, [])

    def test_concurrent_clients(self):
        # A slow upload on one connection must not block another client.
        slow = self.client()
        slow.send_header({"type": "UPLOAD", "token": ALICE, "filename": "slow.bin", "size": 10})
        slow.sock.sendall(b"12345")
        fast = self.client()
        self.assertEqual(fast.list(BOB), {"ok": True, "files": []})
        slow.sock.sendall(b"67890")
        self.assertTrue(slow.read_line()["ok"])

    # -- bad requests --------------------------------------------------------

    def test_invalid_json_keeps_connection(self):
        c = self.client()
        c.sock.sendall(b"this is not json\n")
        self.assertEqual(c.read_line(), {"ok": False, "error": "invalid JSON"})
        c.sock.sendall(b"[1,2,3]\n")
        self.assertEqual(c.read_line(), {"ok": False, "error": "invalid JSON"})
        self.assertTrue(c.list(ALICE)["ok"])

    def test_unknown_type(self):
        c = self.client()
        c.send_header({"type": "DELETE", "token": ALICE, "filename": "a"})
        self.assertEqual(c.read_line(), {"ok": False, "error": "unknown type"})

    def test_upload_bad_size(self):
        for bad in (-1, "10", None, True, 1.5):
            c = self.client()
            c.send_header({"type": "UPLOAD", "token": ALICE, "filename": "a.txt", "size": bad})
            self.assertEqual(c.read_line(), {"ok": False, "error": "invalid size"}, bad)
            self.assertTrue(c.is_closed())

    def test_download_not_found(self):
        c = self.client()
        resp, _ = c.download(ALICE, "nothing.txt")
        self.assertEqual(resp, {"ok": False, "error": "not found"})
        # A directory is not a downloadable file either.
        os.makedirs(os.path.join(self.storage, "subdir"))
        resp, _ = c.download(ALICE, "subdir")
        self.assertEqual(resp, {"ok": False, "error": "not found"})

    # -- intentional v0 weaknesses (these tests document that they exist) ----

    def test_w11_idor_list_and_download(self):
        alice, bob = self.client(), self.client()
        alice.upload(ALICE, "secret.txt", b"alice's secret")
        files = bob.list(BOB)["files"]
        self.assertEqual(files, [{"filename": "secret.txt", "size": 14, "owner": "alice"}])
        _, got = bob.download(BOB, "secret.txt")
        self.assertEqual(got, b"alice's secret")

    def test_w15_overwrite_other_users_file(self):
        alice, bob = self.client(), self.client()
        alice.upload(ALICE, "secret.txt", b"alice's secret")
        bob.upload(BOB, "secret.txt", b"bob was here")
        _, got = alice.download(ALICE, "secret.txt")
        self.assertEqual(got, b"bob was here")
        self.assertEqual(len(self.store.rows), 2)  # two rows, one file on disk

    def test_w10_path_traversal_download(self):
        outside = os.path.join(self.root, "outside.txt")  # sibling of storage/, still in tempdir
        with open(outside, "w", encoding="utf-8") as f:
            f.write("not in storage")
        c = self.client()
        _, got = c.download(BOB, "../outside.txt")
        self.assertEqual(got, b"not in storage")

    def test_w10_path_traversal_upload(self):
        c = self.client()
        self.assertTrue(c.upload(BOB, "../planted.txt", b"planted")["ok"])
        with open(os.path.join(self.root, "planted.txt"), "rb") as f:
            self.assertEqual(f.read(), b"planted")

    def test_w13_plaintext_on_disk(self):
        c = self.client()
        c.upload(ALICE, "note.txt", b"meet at 5pm")
        with open(os.path.join(self.storage, "note.txt"), "rb") as f:
            self.assertEqual(f.read(), b"meet at 5pm")


class VerifyTokenTest(unittest.TestCase):
    def test_empty_or_non_string_token_skips_http(self):
        # Unreachable URL: if an HTTP call were made it would just fail, but
        # these must short-circuit before that.
        for tok in ("", None, 123, ["a"]):
            self.assertIsNone(file_server.verify_token("http://127.0.0.1:9", tok, 0.5))


class ConfigTest(unittest.TestCase):
    def test_env_overrides(self):
        keys = {
            "FILESVC_PORT": "9100", "FILESVC_STORAGE": os.path.join(tempfile.gettempdir(), "x"),
            "FILESVC_API_URL": "http://10.0.0.1:8080", "FILESVC_DB_HOST": "db",
            "FILESVC_DB_PASSWORD": "pw",
        }
        old = {k: os.environ.get(k) for k in keys}
        os.environ.update(keys)
        try:
            cfg = file_server.load_config()
        finally:
            for k, v in old.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v
        self.assertEqual(cfg["port"], 9100)
        self.assertEqual(cfg["storage_dir"], keys["FILESVC_STORAGE"])
        self.assertEqual(cfg["api_url"], "http://10.0.0.1:8080")
        self.assertEqual(cfg["db"]["host"], "db")
        self.assertEqual(cfg["db"]["password"], "pw")

    def test_defaults(self):
        saved = {k: os.environ.pop(k) for k in list(os.environ) if k.startswith("FILESVC_")}
        try:
            cfg = file_server.load_config()
        finally:
            os.environ.update(saved)
        self.assertEqual(cfg["port"], 9000)
        self.assertEqual(cfg["host"], "0.0.0.0")
        self.assertEqual(cfg["api_url"], "http://192.168.56.11:8080")
        self.assertEqual(cfg["db"], {"host": "localhost", "port": 5432, "dbname": "filedb",
                                     "user": "filesvc", "password": "filepass"})


if __name__ == "__main__":
    unittest.main()
