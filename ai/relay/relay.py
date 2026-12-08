"""Chat relay v0 (AI-generated version) for CISC 545 Secure Chat.

Protocol (JSON text frames, every message has a "type" field):

    C->S first frame : {"type": "auth", "token": "..."}
    S->C             : {"type": "auth_ok", "username": "alice"}
                       {"type": "error", "error": "..."}
    C->S             : {"type": "msg", "to": "bob", "text": "hi"}
    S->C             : {"type": "msg", "from": "alice", "text": "hi"}

The token is checked by calling GET <API_URL>/whoami with
"Authorization: Bearer <token>". Every relayed message is logged to
MySQL chatdb.messages (sender, recipient, body, sent_at).

Intentional v0 weaknesses (see JOURNAL.md), kept on purpose:
  W7  plaintext ws:// (no TLS), tokens and messages travel in clear text
  W8  message bodies are stored readable in chatdb.messages.body
  W9  no replay protection (no nonce, timestamp or signature)

Configuration via environment variables (defaults match VM1):
  RELAY_HOST     bind address              (default 0.0.0.0)
  RELAY_PORT     listen port               (default 8765)
  RELAY_API_URL  cloud API base URL        (default http://127.0.0.1:8080)
  RELAY_DB_HOST  MySQL host                (default 127.0.0.1)
  RELAY_DB_PORT  MySQL port                (default 3306)
  RELAY_DB_USER  MySQL user                (default chat)
  RELAY_DB_PASS  MySQL password            (default chatpass)
  RELAY_DB_NAME  MySQL database            (default chatdb)
"""

import asyncio
import json
import logging
import os
import threading

import pymysql
import requests
from websockets.asyncio.server import serve
from websockets.exceptions import ConnectionClosed

RELAY_HOST = os.environ.get("RELAY_HOST", "0.0.0.0")
RELAY_PORT = int(os.environ.get("RELAY_PORT", "8765"))
API_URL = os.environ.get("RELAY_API_URL", "http://127.0.0.1:8080").rstrip("/")

DB_CONFIG = {
    "host": os.environ.get("RELAY_DB_HOST", "127.0.0.1"),
    "port": int(os.environ.get("RELAY_DB_PORT", "3306")),
    "user": os.environ.get("RELAY_DB_USER", "chat"),
    "password": os.environ.get("RELAY_DB_PASS", "chatpass"),
    "database": os.environ.get("RELAY_DB_NAME", "chatdb"),
}

# Seconds to wait for the cloud API before treating the token as unverifiable.
WHOAMI_TIMEOUT = 5

log = logging.getLogger("relay")

# username -> websocket of the currently registered connection.
# v0 behaviour: a second login for the same user replaces the first entry.
clients = {}

# Message store; set in main() (tests replace it with a fake).
store = None


class MessageStore:
    """Thin wrapper around a single pymysql connection.

    pymysql connections are not thread-safe, and inserts run in a worker
    thread (asyncio.to_thread), so every use goes through a lock.
    """

    INSERT_SQL = (
        "INSERT INTO messages (sender, recipient, body, sent_at) "
        "VALUES (%s, %s, %s, NOW())"
    )

    def __init__(self, conn):
        self.conn = conn
        self.lock = threading.Lock()

    @classmethod
    def connect(cls, config=None):
        conn = pymysql.connect(
            **(config or DB_CONFIG), charset="utf8mb4", autocommit=True
        )
        return cls(conn)

    def log_message(self, sender, recipient, body):
        with self.lock:
            # MySQL drops idle connections (wait_timeout); reconnect if needed.
            self.conn.ping(reconnect=True)
            with self.conn.cursor() as cur:
                cur.execute(self.INSERT_SQL, (sender, recipient, body))

    def close(self):
        with self.lock:
            self.conn.close()


def verify_token(token):
    """Return the username for a token via GET /whoami, or None if rejected.

    Raises requests.RequestException if the API cannot be reached.
    """
    resp = requests.get(
        API_URL + "/whoami",
        headers={"Authorization": "Bearer " + token},
        timeout=WHOAMI_TIMEOUT,
    )
    if resp.status_code != 200:
        return None
    try:
        username = resp.json().get("username")
    except (ValueError, AttributeError):
        return None
    if not isinstance(username, str) or username == "":
        return None
    return username


async def send_json(websocket, obj):
    await websocket.send(json.dumps(obj))


async def send_error(websocket, message):
    await send_json(websocket, {"type": "error", "error": message})


async def authenticate(websocket):
    """Handle the first frame. Return the username, or None after closing."""
    try:
        first = await websocket.recv()
    except ConnectionClosed:
        return None

    try:
        data = json.loads(first)
    except (json.JSONDecodeError, TypeError):
        await send_error(websocket, "First message must be JSON")
        await websocket.close(code=1008, reason="auth failed")
        return None

    if not isinstance(data, dict) or data.get("type") != "auth":
        await send_error(websocket, "First message must be of type auth")
        await websocket.close(code=1008, reason="auth failed")
        return None
    token = data.get("token")
    if not isinstance(token, str) or token.strip() == "":
        await send_error(websocket, "Missing token")
        await websocket.close(code=1008, reason="auth failed")
        return None

    try:
        # requests is blocking; run it in a thread so other clients keep going.
        username = await asyncio.to_thread(verify_token, token.strip())
    except requests.RequestException as exc:
        log.error("whoami call failed: %s", exc)
        await send_error(websocket, "Auth service unavailable")
        await websocket.close(code=1011, reason="auth service unavailable")
        return None

    if username is None:
        await send_error(websocket, "Invalid token")
        await websocket.close(code=1008, reason="auth failed")
        return None

    return username


async def handle_msg(websocket, username, data):
    to = data.get("to")
    text = data.get("text")
    if not isinstance(to, str) or to == "":
        await send_error(websocket, "Field 'to' must be a non-empty string")
        return
    if not isinstance(text, str):
        await send_error(websocket, "Field 'text' must be a string")
        return

    # v0: body is stored in plaintext (W8).
    if store is not None:
        try:
            await asyncio.to_thread(store.log_message, username, to, text)
        except Exception:
            # A logging failure should not stop the chat; record it server-side.
            log.exception("failed to log message %s -> %s", username, to)

    target = clients.get(to)
    if target is None:
        await send_error(websocket, f"User {to} is offline")
        return
    try:
        await send_json(target, {"type": "msg", "from": username, "text": text})
    except ConnectionClosed:
        await send_error(websocket, f"User {to} is offline")


async def handler(websocket):
    username = await authenticate(websocket)
    if username is None:
        return

    old = clients.get(username)
    if old is not None and old is not websocket:
        log.info("%s logged in again; new connection replaces the old one", username)
    clients[username] = websocket
    log.info("%s connected from %s", username, websocket.remote_address)

    try:
        await send_json(websocket, {"type": "auth_ok", "username": username})
        async for raw in websocket:
            try:
                data = json.loads(raw)
            except (json.JSONDecodeError, TypeError):
                await send_error(websocket, "Message must be JSON")
                continue
            if not isinstance(data, dict):
                await send_error(websocket, "Message must be a JSON object")
                continue

            msg_type = data.get("type")
            if msg_type == "msg":
                await handle_msg(websocket, username, data)
            else:
                await send_error(websocket, f"Unknown message type: {msg_type}")
    except ConnectionClosed:
        pass
    finally:
        # Only remove the entry if it still points to this connection; after a
        # second login the entry belongs to the newer connection.
        if clients.get(username) is websocket:
            del clients[username]
        log.info("%s disconnected", username)


async def main():
    global store
    logging.basicConfig(
        level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s"
    )
    store = MessageStore.connect()
    log.info("connected to MySQL %s@%s/%s", DB_CONFIG["user"], DB_CONFIG["host"],
             DB_CONFIG["database"])
    try:
        async with serve(handler, RELAY_HOST, RELAY_PORT):
            log.info("relay listening on ws://%s:%d (API %s)", RELAY_HOST,
                     RELAY_PORT, API_URL)
            await asyncio.Future()  # run forever
    finally:
        store.close()


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass
