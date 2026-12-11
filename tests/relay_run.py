"""Relay v0 walk-through from the laptop: two users, spoofed 'from', offline user, fake token."""
import asyncio, json, urllib.request
import websockets

API, RELAY = "http://192.168.56.11:8080", "ws://192.168.56.11:8765"


def login(user):
    req = urllib.request.Request(f"{API}/login", data=json.dumps({"username": user, "password": "wonderland"}).encode(),
                                 headers={"Content-Type": "application/json"})
    return json.loads(urllib.request.urlopen(req, timeout=5).read())["token"]


async def send(ws, who, frame):
    print(f"{who} >> {json.dumps(frame)}")
    await ws.send(json.dumps(frame))


async def recv(ws, who):
    try:
        msg = await asyncio.wait_for(ws.recv(), 3)
        print(f"{who} << {msg}")
    except asyncio.TimeoutError:
        print(f"{who} << (nothing within 3 s)")
    except websockets.ConnectionClosed as e:
        print(f"{who} << connection closed (code {e.code})")


async def main():
    t2, t3 = login("demo2"), login("demo3")
    print(f"tokens from API v0 :8080  demo2={t2}  demo3={t3}\n")
    async with websockets.connect(RELAY) as a, websockets.connect(RELAY) as b:
        await send(a, "demo2", {"type": "auth", "token": t2}); await recv(a, "demo2")
        await send(b, "demo3", {"type": "auth", "token": t3}); await recv(b, "demo3")
        print("\n# normal message")
        await send(a, "demo2", {"type": "msg", "to": "demo3", "text": "hi demo3, this is demo2"}); await recv(b, "demo3")
        print("\n# spoofing: client claims to be admin")
        await send(a, "demo2", {"type": "msg", "to": "demo3", "from": "admin", "text": "I am the admin"}); await recv(b, "demo3")
        print("\n# recipient not connected")
        await send(a, "demo2", {"type": "msg", "to": "nobody", "text": "hello?"}); await recv(a, "demo2")
    print("\n# fake token on a new connection")
    async with websockets.connect(RELAY) as c:
        await send(c, "eve  ", {"type": "auth", "token": "fake_123"}); await recv(c, "eve  "); await recv(c, "eve  ")

asyncio.run(main())
