"""Local tests for client.py against small stub servers.

Run:  python -m unittest -v test_client.py

Stubs started inside the tests (all on 127.0.0.1, random free ports):
  - HTTP API stub   : /register, /login, /whoami with the same status codes and
                      error strings as index.php
  - WebSocket relay : auth / auth_ok / error / msg as in CHAT_RELAY_GUIDE.md
  - TCP file stub   : UPLOAD / DOWNLOAD / LIST as in FILE_SERVICE_GUIDE.md,
                      replies sent in small pieces to exercise framing
"""

import asyncio
import contextlib
import hashlib
import io
import json
import os
import socket
import socketserver
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from websockets.asyncio.server import serve as ws_serve

import client


# ---------------------------------------------------------------------------
# Shared fake identity store (API stub writes it, relay/file stubs read it)
# ---------------------------------------------------------------------------

class Identity:
    def __init__(self):
        self.users = {}      # username -> password
        self.tokens = {}     # token -> username
        self.lock = threading.Lock()

    def issue(self, username):
        with self.lock:
            token = f"{username}_{int(time.time())}_{len(self.tokens)}"
            self.tokens[token] = username
            return token

    def who(self, token):
        with self.lock:
            return self.tokens.get(token)


# ---------------------------------------------------------------------------
# HTTP API stub (mirrors index.php responses)
# ---------------------------------------------------------------------------

def make_api_handler(ident: Identity):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def _respond(self, code, data):
            body = json.dumps(data).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _body(self):
            n = int(self.headers.get("Content-Length") or 0)
            try:
                data = json.loads(self.rfile.read(n) or b"null")
            except ValueError:
                data = None
            return data if isinstance(data, dict) else {}

        def do_POST(self):
            body = self._body()
            u, p = body.get("username", ""), body.get("password", "")
            if self.path not in ("/register", "/login"):
                return self._respond(404, {"error": "Invalid endpoint"})
            if u == "" or p == "":
                return self._respond(400, {"error": "No username or password"})
            if self.path == "/register":
                if u in ident.users:
                    return self._respond(409, {"error": "Existed username"})
                ident.users[u] = p
                return self._respond(200, {"message": "Registered successfully", "username": u})
            if ident.users.get(u) != p:
                return self._respond(401, {"error": "Incorrect username or password"})
            return self._respond(200, {"token": ident.issue(u)})

        def do_GET(self):
            if self.path != "/whoami":
                return self._respond(404, {"error": "Invalid endpoint"})
            auth = self.headers.get("Authorization", "")
            token = auth[7:].strip() if auth.lower().startswith("bearer ") else auth.strip()
            if token == "":
                return self._respond(401, {"error": "Missing token"})
            user = ident.who(token)
            if user is None:
                return self._respond(401, {"error": "Invalid token"})
            return self._respond(200, {"username": user})

    return Handler


# ---------------------------------------------------------------------------
# TCP file service stub
# ---------------------------------------------------------------------------

class FileStub(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, ident: Identity):
        self.ident = ident
        self.files = {}          # filename -> (owner, bytes)
        self.headers_seen = []
        super().__init__(("127.0.0.1", 0), FileHandler)


class FileHandler(socketserver.StreamRequestHandler):
    def _send_slowly(self, data: bytes, piece=1000):
        # Split writes so the client cannot rely on one recv() == one message.
        for i in range(0, len(data), piece):
            self.wfile.write(data[i:i + piece])
            self.wfile.flush()

    def _reply(self, obj):
        line = json.dumps(obj).encode("utf-8") + b"\n"
        half = len(line) // 2
        self.wfile.write(line[:half])
        self.wfile.flush()
        time.sleep(0.01)
        self.wfile.write(line[half:])
        self.wfile.flush()

    def handle(self):
        srv: FileStub = self.server
        line = self.rfile.readline()
        if not line:
            return
        try:
            hdr = json.loads(line)
        except ValueError:
            return self._reply({"ok": False, "error": "bad json"})
        srv.headers_seen.append(hdr)
        user = srv.ident.who(hdr.get("token", ""))
        if user is None:
            # Like the guide: reply and close without reading an upload body.
            return self._reply({"ok": False, "error": "invalid token"})
        kind = hdr.get("type")
        if kind == "UPLOAD":
            size = int(hdr["size"])
            buf = b""
            while len(buf) < size:
                block = self.rfile.read(min(65536, size - len(buf)))
                if not block:
                    return
                buf += block
            srv.files[hdr["filename"]] = (user, buf)
            return self._reply({"ok": True, "id": len(srv.files)})
        if kind == "DOWNLOAD":
            entry = srv.files.get(hdr.get("filename"))
            if entry is None:
                return self._reply({"ok": False, "error": "not found"})
            data = entry[1]
            self._reply({"ok": True, "size": len(data)})
            return self._send_slowly(data)
        if kind == "LIST":
            files = [{"filename": n, "size": len(d), "owner": o} for n, (o, d) in srv.files.items()]
            return self._reply({"ok": True, "files": files})
        if kind == "TRUNCATE":
            return
        return self._reply({"ok": False, "error": "unknown type"})


# ---------------------------------------------------------------------------
# WebSocket relay stub
# ---------------------------------------------------------------------------

class RelayStub:
    def __init__(self, ident: Identity, typed=True):
        self.ident = ident
        self.typed = typed       # False: send {"from","text"} without "type"
        self.clients = {}
        self.received = []       # (sender, frame dict) of every relayed frame

    async def handler(self, ws):
        try:
            first = json.loads(await ws.recv())
        except ValueError:
            await ws.send(json.dumps({"type": "error", "error": "bad json"}))
            return
        user = self.ident.who(first.get("token", "")) if first.get("type") == "auth" else None
        if user is None:
            await ws.send(json.dumps({"type": "error", "error": "Invalid token"}))
            await ws.close()
            return
        self.clients[user] = ws
        await ws.send(json.dumps({"type": "auth_ok", "username": user}))
        try:
            async for raw in ws:
                msg = json.loads(raw)
                self.received.append((user, msg))
                target = self.clients.get(msg.get("to"))
                if target is None:
                    await ws.send(json.dumps({"type": "error", "error": f"{msg.get('to')} is offline"}))
                    continue
                out = {"from": user, "text": msg.get("text")}
                if self.typed:
                    out = {"type": "msg", **out}
                await target.send(json.dumps(out))
        finally:
            if self.clients.get(user) is ws:
                self.clients.pop(user, None)

    async def kick(self, user):
        ws = self.clients.get(user)
        if ws is not None:
            await ws.close()


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def run_cli(*argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        rc = client.main(list(argv))
    return rc, out.getvalue(), err.getvalue()


class StubEnv(unittest.TestCase):
    """Starts the HTTP API stub and TCP file stub once per test class."""

    @classmethod
    def setUpClass(cls):
        cls.ident = Identity()
        cls.api = ThreadingHTTPServer(("127.0.0.1", 0), make_api_handler(cls.ident))
        cls.api.daemon_threads = True
        threading.Thread(target=cls.api.serve_forever, daemon=True).start()
        cls.files = FileStub(cls.ident)
        threading.Thread(target=cls.files.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.api.shutdown()
        cls.api.server_close()
        cls.files.shutdown()
        cls.files.server_close()

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.tmpdir = Path(self.tmp.name)
        self.homes = {}

    def tearDown(self):
        self.tmp.cleanup()

    def cli(self, *argv, user="default"):
        """Run the CLI pointed at the stubs, with a per-user token directory."""
        home = self.homes.setdefault(user, self.tmpdir / f"home_{user}")
        api_port = self.api.server_address[1]
        files_port = self.files.server_address[1]
        return run_cli("--api", f"http://127.0.0.1:{api_port}",
                       "--relay", "ws://127.0.0.1:1",
                       "--files", f"127.0.0.1:{files_port}",
                       "--home", str(home), *argv)

    def login_as(self, user, password="pw"):
        self.cli("register", user, password, user=user)
        rc, out, _ = self.cli("login", user, password, user=user)
        self.assertEqual(rc, 0, out)


# ---------------------------------------------------------------------------
# Tests: configuration
# ---------------------------------------------------------------------------

def ns(**kw):
    base = dict(net=None, api=None, relay=None, files=None, files_port=None, home=None)
    base.update(kw)
    return SimpleNamespace(**base)


class ConfigTests(unittest.TestCase):
    def test_default_is_hostonly(self):
        cfg = client.build_config(ns(), env={})
        self.assertEqual(cfg.api, "http://192.168.56.11:8080")
        self.assertEqual(cfg.relay, "ws://192.168.56.11:8765")
        self.assertEqual((cfg.files_host, cfg.files_port), ("192.168.56.12", 9000))
        self.assertEqual(cfg.token_path, Path.home() / ".securechat" / "token")

    def test_tailscale_preset_via_env_and_flag(self):
        for args, env in ((ns(), {"CHAT_NET": "tailscale"}), (ns(net="tailscale"), {})):
            cfg = client.build_config(args, env=env)
            self.assertEqual(cfg.api, "http://100.72.63.41:8080")
            self.assertEqual(cfg.relay, "ws://100.72.63.41:8765")
            self.assertEqual(cfg.files_host, "100.122.86.85")

    def test_env_overrides(self):
        env = {"CHAT_API": "http://h:1/", "CHAT_RELAY": "ws://h:2",
               "CHAT_FILES": "f", "CHAT_FILES_PORT": "3", "CHAT_HOME": "x"}
        cfg = client.build_config(ns(), env=env)
        self.assertEqual(cfg.api, "http://h:1")          # trailing slash stripped
        self.assertEqual(cfg.relay, "ws://h:2")
        self.assertEqual((cfg.files_host, cfg.files_port), ("f", 3))
        self.assertEqual(cfg.token_path, Path("x") / "token")

    def test_flags_beat_env(self):
        env = {"CHAT_API": "http://env:1", "CHAT_FILES": "env"}
        cfg = client.build_config(ns(api="http://flag:1", files="flag:77"), env=env)
        self.assertEqual(cfg.api, "http://flag:1")
        self.assertEqual((cfg.files_host, cfg.files_port), ("flag", 77))
        # --net on the command line ignores CHAT_* host env vars
        cfg = client.build_config(ns(net="hostonly"), env=env)
        self.assertEqual(cfg.api, "http://192.168.56.11:8080")

    def test_config_command_prints_hosts(self):
        rc, out, _ = run_cli("--net", "tailscale", "config")
        self.assertEqual(rc, 0)
        self.assertIn("100.122.86.85:9000", out)


# ---------------------------------------------------------------------------
# Tests: cloud API
# ---------------------------------------------------------------------------

class ApiTests(StubEnv):
    def test_register_then_duplicate(self):
        rc, out, _ = self.cli("register", "alice", "pass1")
        self.assertEqual(rc, 0)
        self.assertIn("[200]", out)
        rc, out, _ = self.cli("register", "alice", "pass1")
        self.assertEqual(rc, 1)
        self.assertIn("[409]", out)
        self.assertIn("Existed username", out)

    def test_register_empty_password(self):
        rc, out, _ = self.cli("register", "nopw", "")
        self.assertEqual(rc, 1)
        self.assertIn("[400]", out)

    def test_login_wrong_and_right(self):
        self.cli("register", "carol", "pw")
        rc, out, _ = self.cli("login", "carol", "wrong")
        self.assertEqual(rc, 1)
        self.assertIn("[401]", out)
        self.assertFalse((self.tmpdir / "home_default" / "token").exists())
        rc, out, _ = self.cli("login", "carol", "pw")
        self.assertEqual(rc, 0)
        token_file = self.tmpdir / "home_default" / "token"
        self.assertTrue(token_file.read_text(encoding="utf-8").startswith("carol_"))

    def test_whoami(self):
        self.login_as("dave")
        rc, out, _ = self.cli("whoami", user="dave")
        self.assertEqual((rc, out.strip()), (0, "dave"))

    def test_whoami_token_with_trailing_newline(self):
        self.login_as("erin")
        tf = self.homes["erin"] / "token"
        tf.write_text(tf.read_text(encoding="utf-8") + "\r\n", encoding="utf-8")
        rc, out, _ = self.cli("whoami", user="erin")
        self.assertEqual((rc, out.strip()), (0, "erin"))

    def test_whoami_not_logged_in(self):
        rc, out, err = self.cli("whoami", user="nobody")
        self.assertEqual(rc, 1)
        self.assertIn("not logged in", err)

    def test_whoami_bad_token(self):
        home = self.tmpdir / "home_forged"
        home.mkdir()
        (home / "token").write_text("forged_123", encoding="utf-8")
        rc, out, _ = self.cli("whoami", user="forged")
        self.assertEqual(rc, 1)
        self.assertIn("Invalid token", out)

    def test_api_down_is_friendly(self):
        rc, out, err = run_cli("--api", f"http://127.0.0.1:{free_port()}",
                               "--home", str(self.tmpdir), "register", "a", "b")
        self.assertEqual(rc, 1)
        self.assertIn("cannot connect to the API", err)
        self.assertNotIn("Traceback", err)


# ---------------------------------------------------------------------------
# Tests: file service
# ---------------------------------------------------------------------------

class FileTests(StubEnv):
    def setUp(self):
        super().setUp()
        self.login_as("alice")
        self.login_as("bob")

    def test_upload_download_roundtrip_binary(self):
        src = self.tmpdir / "photo.png"
        data = os.urandom(300_000) + b"\n{\"ok\":true}\n" + bytes(range(256))
        src.write_bytes(data)
        rc, out, _ = self.cli("upload", str(src), user="alice")
        self.assertEqual(rc, 0, out)
        self.assertIn("id=", out)
        # only the bare file name is sent, never the local directory
        up = [h for h in self.files.headers_seen if h.get("type") == "UPLOAD"][-1]
        self.assertEqual(up["filename"], "photo.png")
        self.assertEqual(up["size"], len(data))

        dst = self.tmpdir / "photo_downloaded.png"
        rc, out, _ = self.cli("download", "photo.png", "-o", str(dst), user="alice")
        self.assertEqual(rc, 0, out)
        self.assertEqual(hashlib.sha256(dst.read_bytes()).hexdigest(),
                         hashlib.sha256(data).hexdigest())

    def test_empty_file(self):
        src = self.tmpdir / "empty.txt"
        src.write_bytes(b"")
        self.assertEqual(self.cli("upload", str(src), user="alice")[0], 0)
        dst = self.tmpdir / "empty_dl.txt"
        self.assertEqual(self.cli("download", "empty.txt", "-o", str(dst), user="alice")[0], 0)
        self.assertEqual(dst.read_bytes(), b"")

    def test_download_does_not_overwrite_without_force(self):
        src = self.tmpdir / "a.txt"
        src.write_bytes(b"new content")
        self.cli("upload", str(src), user="alice")
        dst = self.tmpdir / "existing.txt"
        dst.write_bytes(b"keep me")
        with mock.patch("sys.stdin", io.StringIO("")):          # not a tty: no prompt
            rc, out, _ = self.cli("download", "a.txt", "-o", str(dst), user="alice")
        self.assertEqual(rc, 1)
        self.assertIn("not overwriting", out)
        self.assertEqual(dst.read_bytes(), b"keep me")
        # interactive "n" keeps the file
        with mock.patch.object(client, "_confirm_overwrite", return_value=False):
            rc, out, _ = self.cli("download", "a.txt", "-o", str(dst), user="alice")
        self.assertEqual((rc, dst.read_bytes()), (1, b"keep me"))
        # interactive "y" overwrites
        with mock.patch.object(client, "_confirm_overwrite", return_value=True):
            rc, out, _ = self.cli("download", "a.txt", "-o", str(dst), user="alice")
        self.assertEqual((rc, dst.read_bytes()), (0, b"new content"))
        dst.write_bytes(b"keep me")
        rc, _, _ = self.cli("download", "a.txt", "-o", str(dst), "--force", user="alice")
        self.assertEqual(rc, 0)
        self.assertEqual(dst.read_bytes(), b"new content")

    def test_download_default_dest_is_basename_in_cwd(self):
        self.files.files["../outside.txt"] = ("alice", b"x")
        work = self.tmpdir / "work"
        work.mkdir()
        old = os.getcwd()
        os.chdir(work)
        try:
            rc, out, _ = self.cli("download", "../outside.txt", user="bob")
        finally:
            os.chdir(old)
        self.assertEqual(rc, 0, out)
        self.assertTrue((work / "outside.txt").exists())
        self.assertFalse((self.tmpdir / "outside.txt").exists())

    def test_download_not_found(self):
        dst = self.tmpdir / "nf.bin"
        rc, out, _ = self.cli("download", "missing.bin", "-o", str(dst), user="alice")
        self.assertEqual(rc, 1)
        self.assertIn("not found", out)
        self.assertFalse(dst.exists())

    def test_ls_shows_files_and_owner(self):
        src = self.tmpdir / "secret.txt"
        src.write_bytes(b"top secret")
        self.cli("upload", str(src), user="alice")
        rc, out, _ = self.cli("ls", user="bob")   # v0 server lists everyone's files
        self.assertEqual(rc, 0)
        self.assertIn("secret.txt", out)
        self.assertIn("alice", out)
        self.assertIn("10", out)

    def test_invalid_token_upload(self):
        home = self.tmpdir / "home_forged"
        home.mkdir()
        (home / "token").write_text("forged_1", encoding="utf-8")
        src = self.tmpdir / "x.bin"
        src.write_bytes(b"y" * 100)
        rc, out, err = self.cli("upload", str(src), user="forged")
        self.assertEqual(rc, 1)
        # Depending on TCP timing the client sees the error header or a reset.
        self.assertTrue("invalid token" in out or "error:" in err, (out, err))
        self.assertNotIn("Traceback", err)

    def test_upload_missing_local_file(self):
        rc, _, err = self.cli("upload", str(self.tmpdir / "nope.bin"), user="alice")
        self.assertEqual(rc, 1)
        self.assertIn("no such file", err)

    def test_file_service_down(self):
        rc, _, err = run_cli("--files", f"127.0.0.1:{free_port()}",
                             "--home", str(self.homes["alice"]), "ls")
        self.assertEqual(rc, 1)
        self.assertIn("cannot connect to the file service", err)

    def test_truncated_download_is_reported(self):
        # A server that announces 1000 bytes but sends 10, then closes.
        lsock = socket.socket()
        lsock.bind(("127.0.0.1", 0))
        lsock.listen(1)

        def serve_once():
            conn, _ = lsock.accept()
            with conn:
                conn.makefile("rb").readline()
                conn.sendall(b'{"ok":true,"size":1000}\n' + b"z" * 10)
            lsock.close()

        threading.Thread(target=serve_once, daemon=True).start()
        dst = self.tmpdir / "trunc.bin"
        rc, _, err = run_cli("--files", f"127.0.0.1:{lsock.getsockname()[1]}",
                             "--home", str(self.homes["alice"]),
                             "download", "t.bin", "-o", str(dst))
        self.assertEqual(rc, 1)
        self.assertIn("got 10 of 1000 bytes", err)
        self.assertFalse(dst.exists())


# ---------------------------------------------------------------------------
# Tests: chat
# ---------------------------------------------------------------------------

class ChatTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.ident = Identity()
        self.relay = RelayStub(self.ident)
        self.server = await ws_serve(self.relay.handler, "127.0.0.1", 0)
        port = self.server.sockets[0].getsockname()[1]
        self.url = f"ws://127.0.0.1:{port}"

    async def asyncTearDown(self):
        self.server.close()
        await self.server.wait_closed()

    def user(self, name):
        """Start a chat session for `name`; return (inbox, output list, task)."""
        token = self.ident.issue(name)
        inbox: asyncio.Queue = asyncio.Queue()
        out = []
        task = asyncio.create_task(client.chat_session(self.url, token, inbox.get, out.append))
        return inbox, out, task

    async def wait_for(self, out, needle, timeout=3):
        deadline = asyncio.get_running_loop().time() + timeout
        while not any(needle in line for line in out):
            if asyncio.get_running_loop().time() > deadline:
                self.fail(f"{needle!r} not in {out}")
            await asyncio.sleep(0.01)

    async def test_alice_to_bob(self):
        a_in, a_out, a_task = self.user("alice")
        b_in, b_out, b_task = self.user("bob")
        await self.wait_for(a_out, "connected as alice")
        await self.wait_for(b_out, "connected as bob")
        await a_in.put("bob: hi there: with colon")
        await self.wait_for(b_out, "[alice] hi there: with colon")
        self.assertEqual(self.relay.received[-1][1],
                         {"type": "msg", "to": "bob", "text": "hi there: with colon"})
        await b_in.put("alice: hello back")
        await self.wait_for(a_out, "[bob] hello back")
        await a_in.put("/quit")
        await b_in.put(None)        # EOF also ends the session
        self.assertEqual(await asyncio.wait_for(a_task, 3), 0)
        self.assertEqual(await asyncio.wait_for(b_task, 3), 0)

    async def test_offline_error_and_bad_syntax(self):
        a_in, a_out, a_task = self.user("alice")
        await self.wait_for(a_out, "connected as alice")
        await a_in.put("no colon here")
        await self.wait_for(a_out, "usage:")
        await a_in.put("carol: are you there?")
        await self.wait_for(a_out, "error: carol is offline")
        # the malformed line was never sent
        self.assertEqual([m["to"] for _, m in self.relay.received], ["carol"])
        await a_in.put("/quit")
        self.assertEqual(await asyncio.wait_for(a_task, 3), 0)

    async def test_untyped_relay_messages(self):
        self.relay.typed = False
        a_in, a_out, a_task = self.user("alice")
        b_in, b_out, b_task = self.user("bob")
        await self.wait_for(b_out, "connected as bob")
        await self.wait_for(a_out, "connected as alice")
        await a_in.put("bob: plain")
        await self.wait_for(b_out, "[alice] plain")
        await a_in.put("/quit")
        await b_in.put("/quit")
        await asyncio.wait_for(asyncio.gather(a_task, b_task), 3)

    async def test_bad_token(self):
        out = []
        q: asyncio.Queue = asyncio.Queue()
        rc = await asyncio.wait_for(client.chat_session(self.url, "forged_1", q.get, out.append), 3)
        self.assertEqual(rc, 1)
        self.assertTrue(any("auth failed: Invalid token" in l for l in out), out)

    async def test_relay_closes_connection(self):
        a_in, a_out, a_task = self.user("alice")
        await self.wait_for(a_out, "connected as alice")
        await self.relay.kick("alice")
        # input is still blocked (nothing queued), session must end anyway
        self.assertEqual(await asyncio.wait_for(a_task, 3), 1)
        self.assertIn("relay closed the connection", a_out)

    async def test_relay_unreachable(self):
        out = []
        q: asyncio.Queue = asyncio.Queue()
        rc = await asyncio.wait_for(
            client.chat_session(f"ws://127.0.0.1:{free_port()}", "t", q.get, out.append), 15)
        self.assertEqual(rc, 1)
        self.assertTrue(out[0].startswith("cannot connect to the relay"), out)

    def test_parse_chat_line(self):
        self.assertEqual(client.parse_chat_line("bob: hello"), ("bob", "hello"))
        self.assertEqual(client.parse_chat_line(" bob :  a:b "), ("bob", "a:b"))
        for bad in ("hello", "bob:", ": hi", "bob smith: hi"):
            self.assertIsNone(client.parse_chat_line(bad), bad)


if __name__ == "__main__":
    unittest.main()
