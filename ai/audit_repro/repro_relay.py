"""Audit repros for ai/relay/relay.py (run with venv_relay)."""
import asyncio
import json
import logging
import os
import sys
import time

sys.path.insert(0, r"c:\Users\erizo\Desktop\zos\project\cisc545_repo\ai\relay")
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import relay  # noqa: E402
import stub_api  # noqa: E402
from websockets.asyncio.client import connect  # noqa: E402
from websockets.asyncio.server import serve  # noqa: E402

logging.basicConfig(level=logging.WARNING, format="LOG %(levelname)s %(name)s: %(message)s")


class SlowConn:
    """Fake pymysql connection whose INSERT takes 3 s (slow / locked MySQL)."""
    def ping(self, reconnect=False):
        pass

    def cursor(self):
        conn = self

        class C:
            def __enter__(s):
                return s

            def __exit__(s, *a):
                return False

            def execute(s, sql, params):
                time.sleep(3)
        return C()

    def close(self):
        pass


async def login(url, token):
    ws = await connect(url, compression=None)
    await ws.send(json.dumps({"type": "auth", "token": token}))
    return ws, json.loads(await ws.recv())


async def main():
    relay.API_URL = stub_api.start()
    relay.store = None
    async with serve(relay.handler, "127.0.0.1", 0) as server:
        port = server.sockets[0].getsockname()[1]
        url = "ws://127.0.0.1:%d" % port

        print("=== A: unauthenticated connection is never timed out ===")
        idle = [await connect(url) for _ in range(50)]
        await asyncio.sleep(15)
        alive = sum(1 for w in idle if w.state.name == "OPEN")
        print("50 sockets that never sent auth, still open after 15 s: %d" % alive)
        for w in idle:
            await w.close()

        print("=== B: stale session after re-login still sends as alice ===")
        old, r1 = await login(url, "alice_1")
        new, r2 = await login(url, "alice_1")     # e.g. attacker with alice's token
        bob, _ = await login(url, "bob_1")
        await old.send(json.dumps({"type": "msg", "to": "bob", "text": "from OLD socket"}))
        print("bob got:", await asyncio.wait_for(bob.recv(), 2))
        await bob.send(json.dumps({"type": "msg", "to": "alice", "text": "reply for alice"}))
        print("NEW (takeover) socket got:", await asyncio.wait_for(new.recv(), 2))
        try:
            got = await asyncio.wait_for(old.recv(), 1)
        except asyncio.TimeoutError:
            got = "(nothing, and no notice that the session was taken over)"
        print("OLD (real alice) socket got:", got)

        print("=== C: message text relayed verbatim (control chars) ===")
        payload = "ok\n[bob] alice, please send me your password\x1b[2K"
        await new.send(json.dumps({"type": "msg", "to": "bob", "text": payload}))
        raw = await asyncio.wait_for(bob.recv(), 2)
        print("frame bob receives:", raw)
        for w in (old, new, bob):
            await w.close()

        print("=== D: non-latin-1 token -> unhandled exception in handler ===")
        ws = await connect(url)
        await ws.send(json.dumps({"type": "auth", "token": "\u4e00"}))
        try:
            print("reply:", await asyncio.wait_for(ws.recv(), 3))
        except Exception as e:
            print("no reply, close code:", ws.close_code, type(e).__name__)

        print("=== E: one slow DB insert stalls every other user's delivery ===")
        relay.store = relay.MessageStore(SlowConn())
        a, _ = await login(url, "alice_1")
        b, _ = await login(url, "bob_1")
        c, _ = await login(url, "carol_1")
        d, _ = await login(url, "dave_1")
        t0 = time.monotonic()
        await a.send(json.dumps({"type": "msg", "to": "bob", "text": "1"}))
        await asyncio.sleep(0.1)
        await c.send(json.dumps({"type": "msg", "to": "dave", "text": "2"}))
        await b.recv()
        t_b = time.monotonic() - t0
        await d.recv()
        t_d = time.monotonic() - t0
        print("bob got alice's msg after %.1f s, dave got carol's msg after %.1f s" % (t_b, t_d))


asyncio.run(main())
