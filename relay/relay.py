import asyncio
import json
import os

import requests
from websockets.asyncio.server import serve
from websockets.exceptions import ConnectionClosed

API_URL = os.environ.get("RELAY_API_URL", "http://127.0.0.1:8080")
HOST = "0.0.0.0"
PORT = int(os.environ.get("RELAY_PORT", "8765"))

clients = {}  # username -> websocket, shared by every connection


def verify_token(token):
    try:
        r = requests.get(
            f"{API_URL}/whoami",
            headers={"Authorization": f"Bearer {token}"},
            timeout=5,
        )
        if r.status_code == 200:
            return r.json().get("username")
    except (requests.exceptions.RequestException, ValueError):
        pass
    return None


async def send_json(websocket, obj):
    await websocket.send(json.dumps(obj))


async def reject(websocket, reason):
    await send_json(websocket, {"type": "error", "error": reason})
    await websocket.close()


async def handler(websocket):
    print("connected:", websocket.remote_address)
    first = await websocket.recv()

    try:
        msg = json.loads(first)
    except json.JSONDecodeError:
        await reject(websocket, "First message must be JSON")
        return

    if not isinstance(msg, dict) or msg.get("type") != "auth":
        await reject(websocket, "Expected auth message")
        return

    token = msg.get("token")
    if not token:
        await reject(websocket, "Missing token")
        return

    username = await asyncio.to_thread(verify_token, token)
    if username is None:
        await reject(websocket, "Invalid token")
        return

    old = clients.get(username)
    clients[username] = websocket
    if old is not None:
        try:
            await send_json(old, {"type": "error", "error": "Logged in from another connection"})
            await old.close()
        except ConnectionClosed:
            pass
        print("replaced old session:", username)

    await send_json(websocket, {"type": "auth_ok", "username": username})
    print("auth ok:", username)

    try:
        async for raw in websocket:
            try:
                data = json.loads(raw)
            except json.JSONDecodeError:
                await send_json(websocket, {"type": "error", "error": "Message must be JSON"})
                continue

            if not isinstance(data, dict) or data.get("type") != "msg":
                await send_json(websocket, {"type": "error", "error": "Unknown message type"})
                continue

            to = data.get("to")
            text = data.get("text")
            if not isinstance(to, str) or not isinstance(text, str):
                await send_json(websocket, {"type": "error", "error": "Need 'to' and 'text'"})
                continue

            target = clients.get(to)
            if target is None:
                await send_json(websocket, {"type": "error", "error": f"User {to} is offline"})
                continue

            try:
                await send_json(target, {"type": "msg", "from": username, "text": text})
            except ConnectionClosed:
                await send_json(websocket, {"type": "error", "error": f"User {to} is offline"})
    except ConnectionClosed:
        pass
    finally:
        if clients.get(username) is websocket:
            del clients[username]
        print("disconnected:", username)


async def main():
    server = await serve(handler, HOST, PORT)
    print(f"relay listening on ws://{HOST}:{PORT}, API {API_URL}")
    await server.serve_forever()


if __name__ == "__main__":
    asyncio.run(main())