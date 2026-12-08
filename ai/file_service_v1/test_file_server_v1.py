"""Local tests for file_server_v1.py (no VM, no PostgreSQL needed).

- /whoami is a small stub HTTP server (200 {"username"} / 401).
- The DB is replaced by InMemoryStore (same methods as PostgresStore).
  PostgresStoreSqlTest additionally runs PostgresStore's own SQL against
  sqlite3 through a thin translation shim (see the caveats there).
- Storage lives in a tempfile.TemporaryDirectory.

Run:  python -m unittest -v test_file_server_v1.py
"""

import hashlib
import http.server
import json
import os
import re
import socket
import sqlite3
import sys
import tempfile
import threading
import time
import types
import unittest
import uuid

import file_server_v1 as fs

TOKENS = {"tok-alice": "alice", "tok-bob": "bob"}
ALICE = "tok-alice"
BOB = "tok-bob"
UUID_BIN = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\.bin$")


class StubWhoami(http.server.BaseHTTPRequestHandler):
    """Mimics GET /whoami of the cloud API."""

    calls = 0

    def do_GET(self):
        StubWhoami.calls += 1
        if self.path != "/whoami":
            return self._reply(404, {"error": "not found"})
        auth = self.headers.get("Authorization", "")
        token = auth[len("Bearer "):].strip() if auth.startswith("Bearer ") else ""
        if token not in TOKENS:
            return self._reply(401, {"error": "invalid or expired token"})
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
    """Stand-in for PostgresStore with the same UNIQUE (owner, filename) rule."""

    def __init__(self):
        self.rows = []
        self.lock = threading.Lock()
        self.fail = False

    def put_file(self, owner, filename, size, blob_id):
        with self.lock:
            if self.fail:
                raise RuntimeError("simulated DB outage")
            for r in self.rows:
                if r["owner"] == owner and r["filename"] == filename:
                    old = r["blob_id"]
                    r.update(size=size, blob_id=blob_id)
                    return r["id"], old
            file_id = len(self.rows) + 1
            self.rows.append({"id": file_id, "owner": owner, "filename": filename,
                              "size": size, "blob_id": blob_id})
            return file_id, None

    def get_file(self, owner, filename):
        with self.lock:
            for r in self.rows:
                if r["owner"] == owner and r["filename"] == filename:
                    return r["blob_id"], r["size"]
        return None

    def list_files(self, owner):
        with self.lock:
            return [{"filename": r["filename"], "size": r["size"], "owner": r["owner"]}
                    for r in self.rows if r["owner"] == owner]


class Client:
    """Minimal protocol client that keeps leftover bytes."""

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

    MAX = 64 * 1024  # small limit in most tests; the 10 MiB default is tested separately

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
        self.storage = os.path.join(self.root, "storage_aiv1")
        self.store = InMemoryStore()
        self.servers = []
        self.server = self.start_server()
        self.clients = []

    def tearDown(self):
        for c in self.clients:
            c.close()
        for s in self.servers:
            s.shutdown()
            s.server_close()
        self.tmp.cleanup()

    def start_server(self, api_url=None, **kw):
        kw.setdefault("max_file_size", self.MAX)
        kw.setdefault("idle_timeout", 10.0)
        server = fs.FileServer(("127.0.0.1", 0), self.storage, self.store,
                               api_url or self.api_url, 2.0, **kw)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.servers.append(server)
        return server

    def client(self, server=None):
        c = Client((server or self.server).server_address[1])
        self.clients.append(c)
        return c

    def disk(self):
        return sorted(os.listdir(self.storage))

    def wait_until(self, cond, timeout=3.0):
        deadline = time.time() + timeout
        while not cond() and time.time() < deadline:
            time.sleep(0.05)
        return cond()

    # -- auth ----------------------------------------------------------------

    def test_list_invalid_token_keeps_connection(self):
        c = self.client()
        self.assertEqual(c.list("nope"), {"ok": False, "error": "invalid token"})
        self.assertEqual(c.list(ALICE), {"ok": True, "files": []})

    def test_missing_or_odd_token(self):
        c = self.client()
        for tok in (None, "", 5, ["x"], "tok-alice\r\nX-Evil: 1"):
            hdr = {"type": "LIST"}
            if tok is not None:
                hdr["token"] = tok
            c.send_header(hdr)
            self.assertEqual(c.read_line(), {"ok": False, "error": "invalid token"}, tok)

    def test_upload_invalid_token_closes_connection(self):
        c = self.client()
        resp = c.upload("nope", "a.txt", b"x" * 100)
        self.assertEqual(resp, {"ok": False, "error": "invalid token"})
        self.assertTrue(c.is_closed())
        self.assertEqual(self.disk(), [])
        self.assertEqual(self.store.rows, [])

    def test_api_down_means_invalid_token(self):
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        dead_url = "http://127.0.0.1:%d" % s.getsockname()[1]
        s.close()
        c = self.client(self.start_server(dead_url))
        self.assertEqual(c.list(ALICE), {"ok": False, "error": "invalid token"})

    # -- normal operation and framing ----------------------------------------

    def test_roundtrip_binary_stored_under_uuid(self):
        data = bytes(range(256)) * 100 + os.urandom(30_000)
        c = self.client()
        self.assertEqual(c.upload(ALICE, "photo.png", data), {"ok": True, "id": 1})
        names = self.disk()
        self.assertEqual(len(names), 1)
        self.assertRegex(names[0], UUID_BIN)
        self.assertEqual(names[0], str(self.store.rows[0]["blob_id"]) + ".bin")
        with open(os.path.join(self.storage, names[0]), "rb") as f:
            self.assertEqual(sha(f.read()), sha(data))
        resp, got = c.download(ALICE, "photo.png")
        self.assertEqual(resp, {"ok": True, "size": len(data)})
        self.assertEqual(sha(got), sha(data))
        self.assertEqual(self.store.rows[0]["owner"], "alice")

    def test_body_split_across_sends(self):
        data = b"hello framing, this arrives in two pieces"
        c = self.client()
        c.send_header({"type": "UPLOAD", "token": ALICE, "filename": "split.txt", "size": len(data)})
        c.sock.sendall(data[:10])
        time.sleep(1)
        c.sock.sendall(data[10:])
        self.assertTrue(c.read_line()["ok"])
        self.assertEqual(c.download(ALICE, "split.txt")[1], data)

    def test_header_body_and_next_header_in_one_send(self):
        data = b"ABC\nDEF\n"
        hdr = json.dumps({"type": "UPLOAD", "token": ALICE, "filename": "glued.txt",
                          "size": len(data)}).encode("utf-8") + b"\n"
        nxt = json.dumps({"type": "LIST", "token": ALICE}).encode("utf-8") + b"\n"
        c = self.client()
        c.sock.sendall(hdr + data + nxt)
        self.assertEqual(c.read_line(), {"ok": True, "id": 1})
        self.assertEqual(c.read_line(), {"ok": True, "files": [
            {"filename": "glued.txt", "size": len(data), "owner": "alice"}]})

    def test_multiple_requests_one_connection(self):
        c = self.client()
        for i in range(5):
            self.assertTrue(c.upload(ALICE, "f%d.txt" % i, b"x" * i)["ok"])
        files = c.list(ALICE)["files"]
        self.assertEqual([f["filename"] for f in files], ["f%d.txt" % i for i in range(5)])
        self.assertEqual(c.download(ALICE, "f3.txt")[1], b"xxx")

    def test_zero_byte_upload(self):
        c = self.client()
        self.assertTrue(c.upload(ALICE, "empty.txt", b"")["ok"])
        self.assertEqual(c.download(ALICE, "empty.txt"), ({"ok": True, "size": 0}, b""))

    def test_unicode_filename(self):
        c = self.client()
        self.assertTrue(c.upload(ALICE, "báo cáo 2026.pdf", b"pdf")["ok"])
        self.assertEqual(c.list(ALICE)["files"][0]["filename"], "báo cáo 2026.pdf")
        self.assertEqual(c.download(ALICE, "báo cáo 2026.pdf")[1], b"pdf")

    def test_disconnect_mid_upload_leaves_nothing(self):
        c = self.client()
        c.send_header({"type": "UPLOAD", "token": ALICE, "filename": "half.txt", "size": 1000})
        c.sock.sendall(b"y" * 400)
        time.sleep(0.2)
        c.close()
        self.clients.remove(c)
        self.assertTrue(self.wait_until(lambda: self.disk() == []), self.disk())
        self.assertEqual(self.store.rows, [])

    def test_concurrent_clients(self):
        slow = self.client()
        slow.send_header({"type": "UPLOAD", "token": ALICE, "filename": "slow.bin", "size": 10})
        slow.sock.sendall(b"12345")
        fast = self.client()
        self.assertEqual(fast.list(BOB), {"ok": True, "files": []})
        slow.sock.sendall(b"67890")
        self.assertTrue(slow.read_line()["ok"])

    def test_db_failure_removes_blob(self):
        self.store.fail = True
        c = self.client()
        self.assertEqual(c.upload(ALICE, "a.txt", b"data"), {"ok": False, "error": "database error"})
        self.assertEqual(self.disk(), [])
        # Body was fully read, so the connection is still usable.
        self.store.fail = False
        self.assertTrue(c.upload(ALICE, "a.txt", b"data")["ok"])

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
        self.assertEqual(c.download(ALICE, "nothing.txt")[0], {"ok": False, "error": "not found"})
        self.assertEqual(c.download(ALICE, None)[0], {"ok": False, "error": "not found"})

    def test_row_without_blob_is_not_found(self):
        c = self.client()
        c.upload(ALICE, "a.txt", b"data")
        os.remove(os.path.join(self.storage, self.disk()[0]))
        self.assertEqual(c.download(ALICE, "a.txt")[0], {"ok": False, "error": "not found"})

    # -- W10 path traversal --------------------------------------------------

    def test_w10_download_traversal_is_not_found(self):
        outside = os.path.join(self.root, "outside.txt")
        with open(outside, "w", encoding="utf-8") as f:
            f.write("not in storage")
        c = self.client()
        for name in ("../outside.txt", "..\\outside.txt", outside, "../../../etc/passwd"):
            self.assertEqual(c.download(BOB, name), ({"ok": False, "error": "not found"}, None), name)
        self.assertTrue(c.list(BOB)["ok"])  # connection still fine

    def test_w10_upload_cannot_choose_path(self):
        for name in ("../planted.txt", "..\\planted.txt", "/etc/x", "a/b", "..", ".",
                     "bad\x00name", "new\nline", "x" * 256):
            c = self.client()
            self.assertEqual(c.upload(BOB, name, b"planted"),
                             {"ok": False, "error": "invalid filename"}, repr(name))
            self.assertTrue(c.is_closed())
        self.assertEqual(sorted(os.listdir(self.root)), ["storage_aiv1"])
        self.assertEqual(self.disk(), [])
        self.assertEqual(self.store.rows, [])

    def test_w10_tampered_blob_id_is_rejected(self):
        # Even if a DB row were tampered with, blob_path refuses non-UUIDs.
        c = self.client()
        c.upload(ALICE, "a.txt", b"data")
        self.store.rows[0]["blob_id"] = "../../outside"
        self.assertEqual(c.download(ALICE, "a.txt")[0], {"ok": False, "error": "not found"})

    # -- W11 IDOR ------------------------------------------------------------

    def test_w11_list_and_download_only_own_files(self):
        alice, bob = self.client(), self.client()
        alice.upload(ALICE, "secret.txt", b"alice's secret")
        bob.upload(BOB, "bob.txt", b"bob's file")
        self.assertEqual(bob.list(BOB)["files"], [{"filename": "bob.txt", "size": 10, "owner": "bob"}])
        self.assertEqual(alice.list(ALICE)["files"],
                         [{"filename": "secret.txt", "size": 14, "owner": "alice"}])
        # Same reply as a file that does not exist.
        self.assertEqual(bob.download(BOB, "secret.txt"), ({"ok": False, "error": "not found"}, None))

    def test_w11_owner_field_in_header_is_ignored(self):
        c = self.client()
        c.upload(ALICE, "secret.txt", b"alice's secret")
        c.send_header({"type": "LIST", "token": BOB, "owner": "alice"})
        self.assertEqual(c.read_line(), {"ok": True, "files": []})
        c.send_header({"type": "DOWNLOAD", "token": BOB, "owner": "alice", "filename": "secret.txt"})
        self.assertEqual(c.read_line(), {"ok": False, "error": "not found"})

    # -- W12 size and resource limits -----------------------------------------

    def test_w12_too_large_refused_before_body(self):
        c = self.client()
        StubWhoami.calls = 0
        # Header only, no body is ever sent: the reply must still arrive.
        c.send_header({"type": "UPLOAD", "token": ALICE, "filename": "big.iso", "size": 50 * 1024**3})
        self.assertEqual(c.read_line(), {"ok": False, "error": "too large"})
        self.assertTrue(c.is_closed())
        self.assertEqual(StubWhoami.calls, 0)  # refused before even calling /whoami
        self.assertEqual(self.disk(), [])
        self.assertEqual(self.store.rows, [])

    def test_w12_limit_boundary(self):
        c = self.client()
        self.assertTrue(c.upload(ALICE, "exact.bin", b"z" * self.MAX)["ok"])
        c2 = self.client()
        c2.send_header({"type": "UPLOAD", "token": ALICE, "filename": "over.bin", "size": self.MAX + 1})
        self.assertEqual(c2.read_line(), {"ok": False, "error": "too large"})
        self.assertEqual(len(self.disk()), 1)

    def test_w12_default_limit_is_10_mib(self):
        server = self.start_server(max_file_size=fs.load_config()["max_file_size"])
        self.assertEqual(server.max_file_size, 10 * 1024 * 1024)
        c = self.client(server)
        data = os.urandom(10 * 1024 * 1024)
        self.assertTrue(c.upload(ALICE, "ten.bin", data)["ok"])
        self.assertEqual(sha(c.download(ALICE, "ten.bin")[1]), sha(data))
        c2 = self.client(server)
        c2.send_header({"type": "UPLOAD", "token": ALICE, "filename": "x", "size": 10 * 1024 * 1024 + 1})
        self.assertEqual(c2.read_line(), {"ok": False, "error": "too large"})

    def test_w12_header_line_limit(self):
        c = self.client()
        c.sock.sendall(b"{" + b"a" * 5000 + b"\n")
        self.assertEqual(c.read_line(), {"ok": False, "error": "header too long"})
        self.assertTrue(c.is_closed())
        # A header without any newline is also cut off at the limit.
        c2 = self.client()
        c2.sock.sendall(b"x" * 5000)
        self.assertEqual(c2.read_line(), {"ok": False, "error": "header too long"})

    def test_w12_idle_timeout(self):
        server = self.start_server(idle_timeout=0.5)
        idle = self.client(server)
        self.assertTrue(self.wait_until(idle.is_closed, 3))
        # Stalled upload body: partial file is removed.
        stalled = self.client(server)
        stalled.send_header({"type": "UPLOAD", "token": ALICE, "filename": "s.bin", "size": 100})
        stalled.sock.sendall(b"a" * 10)
        self.assertTrue(self.wait_until(stalled.is_closed, 3))
        self.assertTrue(self.wait_until(lambda: self.disk() == []), self.disk())
        self.assertEqual(self.store.rows, [])

    # -- W15 same-name upload -------------------------------------------------

    def test_w15_other_user_same_name_does_not_overwrite(self):
        alice, bob = self.client(), self.client()
        secret = b"alice's secret"
        a = alice.upload(ALICE, "secret.txt", secret)
        b = bob.upload(BOB, "secret.txt", b"bob was here")
        self.assertNotEqual(a["id"], b["id"])
        self.assertEqual(sha(alice.download(ALICE, "secret.txt")[1]), sha(secret))
        self.assertEqual(bob.download(BOB, "secret.txt")[1], b"bob was here")
        self.assertEqual(len(self.disk()), 2)

    def test_w15_owner_reupload_replaces_own_file(self):
        c = self.client()
        first = c.upload(ALICE, "notes.txt", b"version 1")
        old_disk = self.disk()
        second = c.upload(ALICE, "notes.txt", b"version two")
        self.assertEqual(first["id"], second["id"])
        self.assertEqual(c.download(ALICE, "notes.txt")[1], b"version two")
        self.assertEqual(c.list(ALICE)["files"], [{"filename": "notes.txt", "size": 11, "owner": "alice"}])
        self.assertEqual(len(self.disk()), 1)
        self.assertNotEqual(self.disk(), old_disk)  # new blob, old one deleted


class HelperTest(unittest.TestCase):

    def test_valid_filename(self):
        for ok in ("a.txt", "report final.pdf", "..hidden", "a..b", "x" * 255, "ảnh.png"):
            self.assertTrue(fs.valid_filename(ok), ok)
        for bad in ("", ".", "..", "a/b", "a\\b", "../x", "a\x00", "a\x1f", "a\x7f",
                    "x" * 256, None, 3, ["a"]):
            self.assertFalse(fs.valid_filename(bad), repr(bad))

    def test_blob_path(self):
        with tempfile.TemporaryDirectory() as d:
            u = uuid.uuid4()
            p = fs.blob_path(d, u)
            self.assertEqual(p, os.path.join(os.path.realpath(d), str(u) + ".bin"))
            self.assertEqual(fs.blob_path(d, str(u)), p)
            for bad in ("../../etc/passwd", "", "x", str(u) + "/..", None):
                with self.assertRaises(ValueError, msg=repr(bad)):
                    fs.blob_path(d, bad)

    def test_verify_token_short_circuits(self):
        # Unreachable URL: these must be refused before any HTTP call.
        for tok in ("", None, 123, ["a"], "a b", "a\r\nb", "x" * 1025):
            self.assertIsNone(fs.verify_token("http://127.0.0.1:9", tok, 0.5), repr(tok))


class ConfigTest(unittest.TestCase):

    def test_defaults(self):
        saved = {k: os.environ.pop(k) for k in list(os.environ) if k.startswith("FILESVC_")}
        try:
            cfg = fs.load_config()
        finally:
            os.environ.update(saved)
        self.assertEqual(cfg["port"], 9002)
        self.assertEqual(cfg["host"], "0.0.0.0")
        self.assertEqual(cfg["storage_dir"], os.path.expanduser("~/storage_aiv1"))
        self.assertEqual(cfg["api_url"], "http://192.168.56.11:8082")
        self.assertEqual(cfg["max_file_size"], 10 * 1024 * 1024)
        self.assertEqual(cfg["db"], {"host": "localhost", "port": 5432, "dbname": "filedb",
                                     "user": "filesvc", "password": "filepass"})

    def test_env_overrides(self):
        keys = {"FILESVC_PORT": "9100", "FILESVC_API_URL": "https://192.168.56.11:8443",
                "FILESVC_STORAGE": os.path.join(tempfile.gettempdir(), "x"),
                "FILESVC_MAX_FILE_SIZE": "1000", "FILESVC_IDLE_TIMEOUT": "5",
                "FILESVC_DB_PASSWORD": "pw"}
        old = {k: os.environ.get(k) for k in keys}
        os.environ.update(keys)
        try:
            cfg = fs.load_config()
        finally:
            for k, v in old.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v
        self.assertEqual(cfg["port"], 9100)
        self.assertEqual(cfg["api_url"], "https://192.168.56.11:8443")
        self.assertEqual(cfg["storage_dir"], keys["FILESVC_STORAGE"])
        self.assertEqual(cfg["max_file_size"], 1000)
        self.assertEqual(cfg["idle_timeout"], 5.0)
        self.assertEqual(cfg["db"]["password"], "pw")


# ---------------------------------------------------------------------------
# PostgresStore SQL run against sqlite3 (best effort, no PostgreSQL here)
# ---------------------------------------------------------------------------

class _SqliteConn:
    """Looks enough like a psycopg 3 connection for PostgresStore.

    Translates %s -> ?, NOW() -> CURRENT_TIMESTAMP and drops FOR UPDATE.
    UUIDs are stored as text and converted back. This checks the logic and
    the parameter order of PostgresStore, not PostgreSQL-specific behaviour
    (locking, types, grants).
    """

    def __init__(self, db):
        self.db = db

    def __enter__(self):
        return self

    def __exit__(self, exc_type, *a):
        if exc_type is None:
            self.db.commit()
        else:
            self.db.rollback()

    def transaction(self):
        return self  # commit/rollback handled by __exit__ above

    def execute(self, sql, params=()):
        sql = sql.replace("%s", "?").replace("NOW()", "CURRENT_TIMESTAMP").replace(" FOR UPDATE", "")
        params = tuple(str(p) if isinstance(p, uuid.UUID) else p for p in params)
        return _Result(self.db.execute(sql, params))


class _Result:
    def __init__(self, cur):
        self.cur = cur

    @staticmethod
    def _fix(row):
        return tuple(uuid.UUID(v) if isinstance(v, str) and len(v) == 36 and v.count("-") == 4
                     else v for v in row)

    def fetchone(self):
        row = self.cur.fetchone()
        return self._fix(row) if row else None

    def fetchall(self):
        return [self._fix(r) for r in self.cur.fetchall()]


class PostgresStoreSqlTest(unittest.TestCase):

    def setUp(self):
        db = sqlite3.connect(":memory:", check_same_thread=False)
        with open(os.path.join(os.path.dirname(__file__), "schema_v1.sql"), encoding="utf-8") as f:
            ddl = f.read().split("CREATE TABLE IF NOT EXISTS files_aiv1", 1)[1].split(");", 1)[0]
        ddl = "CREATE TABLE files_aiv1" + ddl + ");"
        ddl = ddl.replace("BIGSERIAL    PRIMARY KEY", "INTEGER PRIMARY KEY AUTOINCREMENT")
        ddl = ddl.replace("DEFAULT NOW()", "DEFAULT CURRENT_TIMESTAMP")
        db.execute(ddl)
        db.commit()
        self.db = db
        fake = types.ModuleType("psycopg")
        fake.connect = lambda **kw: _SqliteConn(db)
        self._saved = sys.modules.get("psycopg")
        sys.modules["psycopg"] = fake
        self.store = fs.PostgresStore({})

    def tearDown(self):
        if self._saved is None:
            sys.modules.pop("psycopg", None)
        else:
            sys.modules["psycopg"] = self._saved
        self.db.close()

    def test_put_get_list(self):
        a1, a2, b1 = uuid.uuid4(), uuid.uuid4(), uuid.uuid4()
        id1, old = self.store.put_file("alice", "s.txt", 5, a1)
        self.assertIsNone(old)
        id2, old = self.store.put_file("bob", "s.txt", 7, b1)
        self.assertIsNone(old)
        self.assertNotEqual(id1, id2)
        self.assertEqual(self.store.get_file("alice", "s.txt"), (a1, 5))
        self.assertEqual(self.store.get_file("bob", "s.txt"), (b1, 7))
        self.assertIsNone(self.store.get_file("carol", "s.txt"))
        # Replace own file: same id, old blob returned.
        self.assertEqual(self.store.put_file("alice", "s.txt", 9, a2), (id1, a1))
        self.assertEqual(self.store.get_file("alice", "s.txt"), (a2, 9))
        self.assertEqual(self.store.list_files("alice"), [{"filename": "s.txt", "size": 9, "owner": "alice"}])
        self.assertEqual(self.store.list_files("bob"), [{"filename": "s.txt", "size": 7, "owner": "bob"}])

    def test_sql_injection_in_filename_is_data(self):
        name = "x'); DROP TABLE files_aiv1; --"
        self.store.put_file("alice", name, 1, uuid.uuid4())
        self.assertEqual(self.store.list_files("alice")[0]["filename"], name)


if __name__ == "__main__":
    unittest.main()
