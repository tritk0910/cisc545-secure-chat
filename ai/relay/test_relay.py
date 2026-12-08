"""Local tests for relay.py (no VM, no MySQL needed).

A stub HTTP server plays the cloud API's GET /whoami, the relay runs on a
random localhost port, and the MySQL store is replaced by an in-memory fake.

Run:  python -m unittest -v test_relay.py
"""

import asyncio
import json
import socket
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from websockets.asyncio.client import connect
from websockets.asyncio.server import serve
from websockets.exceptions import ConnectionClosed

import relay

# token -> username accepted by the stub /whoami
VALID_TOKENS = {
    "alice_1764000000": "alice",
    "bob_1764000001": "bob",
    "carol_1764000002": "carol",
}

# Token for which the stub returns 200 with a body that is not JSON.
BROKEN_JSON_TOKEN = "broken_json"


class StubWhoamiHandler(BaseHTTPRequestHandler):
    """Mimics index.php whoami(): 401 Missing/Invalid token, 200 {"username"}."""

    seen_auth_headers = []

    def do_GET(self):
        if self.path != "/whoami":
            self._reply(404, {"error": "Invalid endpoint"})
            return
        auth = self.headers.get("Authorization", "")
        StubWhoamiHandler.seen_auth_headers.append(auth)
        token = auth[len("Bearer "):].strip() if auth.startswith("Bearer ") else ""
        if token == "":
            self._reply(401, {"error": "Missing token"})
        elif token == BROKEN_JSON_TOKEN:
            body = b"<html>not json</html>"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif token in VALID_TOKENS:
            self._reply(200, {"username": VALID_TOKENS[token]})
        else:
            self._reply(401, {"error": "Invalid token"})

    def _reply(self, code, obj):
        body = json.dumps(obj).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt, *args):  # keep test output quiet
        pass


class FakeStore:
    def __init__(self, fail=False):
        self.rows = []
        self.fail = fail

    def log_message(self, sender, recipient, body):
        if self.fail:
            raise RuntimeError("simulated DB failure")
        self.rows.append((sender, recipient, body))


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class RelayTestCase(unittest.IsolatedAsyncioTestCase):
    @classmethod
    def setUpClass(cls):
        cls.http = ThreadingHTTPServer(("127.0.0.1", 0), StubWhoamiHandler)
        cls.http_thread = threading.Thread(target=cls.http.serve_forever, daemon=True)
        cls.http_thread.start()
        cls.api_url = f"http://127.0.0.1:{cls.http.server_address[1]}"

    @classmethod
    def tearDownClass(cls):
        cls.http.shutdown()
        cls.http.server_close()

    async def asyncSetUp(self):
        relay.API_URL = self.api_url
        relay.clients.clear()
        self.store = FakeStore()
        relay.store = self.store
        StubWhoamiHandler.seen_auth_headers = []
        self.server = await serve(relay.handler, "127.0.0.1", 0)
        port = self.server.sockets[0].getsockname()[1]
        self.url = f"ws://127.0.0.1:{port}"
        self.conns = []

    async def asyncTearDown(self):
        for ws in self.conns:
            await ws.close()
        self.server.close()
        await self.server.wait_closed()
        relay.store = None

    async def open(self):
        ws = await connect(self.url)
        self.conns.append(ws)
        return ws

    async def recv_json(self, ws):
        return json.loads(await asyncio.wait_for(ws.recv(), timeout=5))

    async def login(self, token):
        ws = await self.open()
        await ws.send(json.dumps({"type": "auth", "token": token}))
        reply = await self.recv_json(ws)
        self.assertEqual(reply["type"], "auth_ok", reply)
        return ws, reply

    async def assert_rejected(self, ws, expected_error, code=1008):
        reply = await self.recv_json(ws)
        self.assertEqual(reply, {"type": "error", "error": expected_error})
        with self.assertRaises(ConnectionClosed):
            await asyncio.wait_for(ws.recv(), timeout=5)
        self.assertEqual(ws.close_code, code)

    async def wait_until(self, predicate, timeout=5):
        loop = asyncio.get_running_loop()
        end = loop.time() + timeout
        while not predicate():
            if loop.time() > end:
                self.fail("condition not met in time")
            await asyncio.sleep(0.02)

    # ---- authentication -------------------------------------------------

    async def test_auth_ok_and_bearer_header(self):
        _, reply = await self.login("alice_1764000000")
        self.assertEqual(reply, {"type": "auth_ok", "username": "alice"})
        self.assertEqual(StubWhoamiHandler.seen_auth_headers,
                         ["Bearer alice_1764000000"])
        self.assertIn("alice", relay.clients)

    async def test_invalid_token_rejected_and_closed(self):
        ws = await self.open()
        await ws.send(json.dumps({"type": "auth", "token": "alice_123"}))
        await self.assert_rejected(ws, "Invalid token")
        self.assertEqual(relay.clients, {})

    async def test_missing_token_rejected(self):
        ws = await self.open()
        await ws.send(json.dumps({"type": "auth"}))
        await self.assert_rejected(ws, "Missing token")

    async def test_first_message_not_json(self):
        ws = await self.open()
        await ws.send("alice_1764000000")  # raw token, not the JSON protocol
        await self.assert_rejected(ws, "First message must be JSON")

    async def test_first_message_wrong_type(self):
        ws = await self.open()
        await ws.send(json.dumps({"type": "msg", "to": "bob", "text": "hi"}))
        await self.assert_rejected(ws, "First message must be of type auth")

    async def test_whoami_200_with_non_json_body(self):
        ws = await self.open()
        await ws.send(json.dumps({"type": "auth", "token": BROKEN_JSON_TOKEN}))
        await self.assert_rejected(ws, "Invalid token")

    async def test_api_unreachable(self):
        relay.API_URL = f"http://127.0.0.1:{free_port()}"
        ws = await self.open()
        with self.assertLogs("relay", level="ERROR"):
            await ws.send(json.dumps({"type": "auth", "token": "alice_1764000000"}))
            await self.assert_rejected(ws, "Auth service unavailable", code=1011)

    # ---- relaying -------------------------------------------------------

    async def test_alice_sends_to_bob_and_message_is_logged(self):
        alice, _ = await self.login("alice_1764000000")
        bob, _ = await self.login("bob_1764000001")
        await alice.send(json.dumps({"type": "msg", "to": "bob", "text": "hi bob"}))
        got = await self.recv_json(bob)
        self.assertEqual(got, {"type": "msg", "from": "alice", "text": "hi bob"})
        self.assertEqual(self.store.rows, [("alice", "bob", "hi bob")])

    async def test_unicode_text_roundtrip(self):
        alice, _ = await self.login("alice_1764000000")
        bob, _ = await self.login("bob_1764000001")
        text = "xin chào 👋"
        await alice.send(json.dumps({"type": "msg", "to": "bob", "text": text}))
        got = await self.recv_json(bob)
        self.assertEqual(got["text"], text)
        self.assertEqual(self.store.rows[0][2], text)

    async def test_sender_cannot_spoof_from(self):
        alice, _ = await self.login("alice_1764000000")
        bob, _ = await self.login("bob_1764000001")
        await alice.send(json.dumps(
            {"type": "msg", "to": "bob", "text": "hi", "from": "carol"}))
        got = await self.recv_json(bob)
        self.assertEqual(got["from"], "alice")

    async def test_offline_recipient(self):
        alice, _ = await self.login("alice_1764000000")
        await alice.send(json.dumps({"type": "msg", "to": "bob", "text": "hello?"}))
        got = await self.recv_json(alice)
        self.assertEqual(got, {"type": "error", "error": "User bob is offline"})
        # Guide step 3: every message is logged, even if not delivered.
        self.assertEqual(self.store.rows, [("alice", "bob", "hello?")])

    async def test_bad_messages_after_auth_keep_connection_open(self):
        alice, _ = await self.login("alice_1764000000")
        bob, _ = await self.login("bob_1764000001")
        cases = [
            ("not json", "Message must be JSON"),
            (json.dumps([1, 2]), "Message must be a JSON object"),
            (json.dumps({"type": "history"}), "Unknown message type: history"),
            (json.dumps({"type": "msg", "text": "x"}),
             "Field 'to' must be a non-empty string"),
            (json.dumps({"type": "msg", "to": "bob", "text": 5}),
             "Field 'text' must be a string"),
        ]
        for raw, expected in cases:
            await alice.send(raw)
            self.assertEqual(await self.recv_json(alice),
                             {"type": "error", "error": expected})
        # Still usable afterwards, and nothing invalid was logged.
        self.assertEqual(self.store.rows, [])
        await alice.send(json.dumps({"type": "msg", "to": "bob", "text": "ok"}))
        self.assertEqual((await self.recv_json(bob))["text"], "ok")

    async def test_db_failure_does_not_block_delivery(self):
        relay.store = FakeStore(fail=True)
        alice, _ = await self.login("alice_1764000000")
        bob, _ = await self.login("bob_1764000001")
        with self.assertLogs("relay", level="ERROR"):
            await alice.send(json.dumps({"type": "msg", "to": "bob", "text": "hi"}))
            got = await self.recv_json(bob)
        self.assertEqual(got["text"], "hi")

    async def test_no_replay_protection_v0(self):
        # W9: the same frame sent twice is delivered and logged twice.
        alice, _ = await self.login("alice_1764000000")
        bob, _ = await self.login("bob_1764000001")
        frame = json.dumps({"type": "msg", "to": "bob", "text": "pay 10"})
        await alice.send(frame)
        await alice.send(frame)
        self.assertEqual((await self.recv_json(bob))["text"], "pay 10")
        self.assertEqual((await self.recv_json(bob))["text"], "pay 10")
        self.assertEqual(len(self.store.rows), 2)

    # ---- connection lifecycle -------------------------------------------

    async def test_disconnect_removes_client(self):
        alice, _ = await self.login("alice_1764000000")
        self.assertIn("alice", relay.clients)
        await alice.close()
        await self.wait_until(lambda: "alice" not in relay.clients)

    async def test_second_login_replaces_first(self):
        alice1, _ = await self.login("alice_1764000000")
        alice2, _ = await self.login("alice_1764000000")
        bob, _ = await self.login("bob_1764000001")

        await bob.send(json.dumps({"type": "msg", "to": "alice", "text": "one"}))
        self.assertEqual((await self.recv_json(alice2))["text"], "one")

        # Closing the old connection must not unregister the newer one.
        await alice1.close()
        await asyncio.sleep(0.2)
        self.assertIn("alice", relay.clients)
        await bob.send(json.dumps({"type": "msg", "to": "alice", "text": "two"}))
        self.assertEqual((await self.recv_json(alice2))["text"], "two")


class MessageStoreTest(unittest.TestCase):
    """Checks the SQL MessageStore sends, using a fake pymysql connection."""

    class FakeCursor:
        def __init__(self, log):
            self.log = log

        def execute(self, sql, params):
            self.log.append(("execute", sql, params))

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

    class FakeConn:
        def __init__(self):
            self.log = []

        def ping(self, reconnect=False):
            self.log.append(("ping", reconnect))

        def cursor(self):
            return MessageStoreTest.FakeCursor(self.log)

        def close(self):
            self.log.append(("close",))

    def test_insert_is_parameterized_and_pings_first(self):
        conn = self.FakeConn()
        store = relay.MessageStore(conn)
        store.log_message("alice", "bob", "it's a 'quote'")
        self.assertEqual(conn.log[0], ("ping", True))
        op, sql, params = conn.log[1]
        self.assertEqual(op, "execute")
        self.assertEqual(
            sql,
            "INSERT INTO messages (sender, recipient, body, sent_at) "
            "VALUES (%s, %s, %s, NOW())",
        )
        self.assertEqual(params, ("alice", "bob", "it's a 'quote'"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
