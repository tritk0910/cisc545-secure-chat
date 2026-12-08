# Chat relay v0 (AI-generated version) — notes

AI version of the chat relay, written for comparison with the hand-written
relay. Spec: `CHAT_RELAY_GUIDE.md`. Intentional v0 weaknesses: W7–W9 in `JOURNAL.md`.

Files:

- `relay.py` — the relay (websockets + requests + pymysql)
- `requirements.txt` — dependencies
- `test_relay.py` — local tests (stub /whoami, fake DB)
- `NOTES.md` — this file

## Protocol

All frames are JSON text with a `type` field.

| Direction | JSON | Meaning |
|---|---|---|
| C→S (first frame) | `{"type":"auth","token":"..."}` | authenticate |
| S→C | `{"type":"auth_ok","username":"alice"}` | auth succeeded |
| S→C | `{"type":"error","error":"..."}` | any error (auth, bad message, recipient offline) |
| C→S | `{"type":"msg","to":"bob","text":"hi"}` | send a message |
| S→C | `{"type":"msg","from":"alice","text":"hi"}` | receive a message |

Behaviour:

- Auth failure (not JSON, wrong type, missing token, `/whoami` not 200): send `error`, then close with code 1008. If the API cannot be reached: send `"Auth service unavailable"` and close with 1011.
- `from` is always the username from `/whoami`. A `from` field sent by the client is ignored.
- Every valid `msg` is inserted into `chatdb.messages`, whether or not the recipient is online. If the recipient is offline the sender gets `{"type":"error","error":"User bob is offline"}`. There is no queue.
- A bad frame after auth (not JSON, unknown type, missing `to`/`text`) gets an `error` reply and the connection stays open.
- If the same user logs in twice, the new connection replaces the old one in `clients` (v0 behaviour from the guide). The old socket is not closed. It can still send, but it no longer receives.
- If the DB insert fails, the error is logged on the server and the message is still delivered.

## Configuration (environment variables)

| Variable | Default |
|---|---|
| `RELAY_HOST` | `0.0.0.0` |
| `RELAY_PORT` | `8765` |
| `RELAY_API_URL` | `http://127.0.0.1:8080` |
| `RELAY_DB_HOST` | `127.0.0.1` |
| `RELAY_DB_PORT` | `3306` |
| `RELAY_DB_USER` | `chat` |
| `RELAY_DB_PASS` | `chatpass` |
| `RELAY_DB_NAME` | `chatdb` |

## Deploy and run on VM1 (192.168.56.11)

Copy the folder to the VM (for example `~/ai_relay/`), then:

```bash
source ~/venv/bin/activate
cd ~/ai_relay
pip install -r requirements.txt

# check prerequisites
curl -s http://127.0.0.1:8080/whoami -H "Authorization: Bearer <token>"
mysql -u chat -pchatpass chatdb -e "DESCRIBE messages;"

# foreground (Ctrl+C to stop)
python relay.py

# background
nohup python relay.py > relay.log 2>&1 &
tail -f relay.log
```

The hand-written relay uses the same port (8765), so only one of them can run at a time. Stop the other one first (`ss -ltnp | grep 8765`, then `kill <pid>`), or run this one on another port:

```bash
RELAY_PORT=8766 nohup python relay.py > relay.log 2>&1 &
```

If a laptop cannot connect but the VM can: check `sudo ufw status` and open the port.

## Manual test with `python -m websockets`

Get tokens first:

```bash
curl -s -X POST http://127.0.0.1:8080/login -d '{"username":"alice","password":"..."}'
curl -s -X POST http://127.0.0.1:8080/login -d '{"username":"bob","password":"..."}'
```

Terminal 1 (alice):

```
$ python -m websockets ws://192.168.56.11:8765
> {"type":"auth","token":"alice_1764..."}
< {"type": "auth_ok", "username": "alice"}
> {"type":"msg","to":"bob","text":"hi bob"}
```

Terminal 2 (bob), logged in the same way, should print:

```
< {"type": "msg", "from": "alice", "text": "hi bob"}
```

Other checks:

- A wrong token gives `< {"type": "error", "error": "Invalid token"}` and the connection closes.
- Sending to a user who is not connected gives `< {"type": "error", "error": "User bob is offline"}`.
- Plaintext storage (W8): `mysql -u chat -pchatpass chatdb -e "SELECT * FROM messages ORDER BY sent_at DESC LIMIT 5;"`
- Plaintext transport (W7): capture port 8765 on the host-only interface with Wireshark/tcpdump. The token and the text are readable in the WebSocket frames. Note: the client offers permessage-deflate by default, so payloads may be compressed. Use a client with compression disabled (`websockets.connect(url, compression=None)`) if the capture needs to show readable text.
- No replay protection (W9): resend a captured `msg` frame; it is delivered and logged again.

## Local tests

Run (on Windows, with the venv used during development):

```
python -m unittest -v test_relay.py
```

Result during development: `Ran 17 tests in 3.881s` / `OK` (Windows 11, Python 3.14.7, websockets 17.4).

Covered:

- Auth: valid token, exact `Authorization: Bearer <token>` header, invalid token, missing token, first frame not JSON, first frame of the wrong type, `/whoami` 200 with a non-JSON body, API unreachable. Each failure checks the error text and the close code.
- Relaying alice → bob, `from` set by the server (client `from` ignored), Unicode text, offline recipient, bad frames after auth not closing the connection.
- DB: every message reaches the store, including to an offline recipient. A store failure does not block delivery. The real `MessageStore` sends the parameterized INSERT and calls `ping(reconnect=True)` first (checked with a fake pymysql connection).
- Lifecycle: disconnect removes the user from `clients`. A second login replaces the first, and closing the old socket does not unregister the new one.
- W9: the same frame sent twice is delivered and logged twice.

Not covered:

- Real MySQL: schema, column types, charset, `NOW()`, reconnect after `wait_timeout`.
- The real PHP API. The stub copies `index.php` status codes and JSON, but not its behaviour on bad input, such as SQL errors returning 500.
- Running on Ubuntu, the VM's Python version and installed `websockets` version, ufw, the host-only network.
- Load and concurrency beyond a few clients, very large frames (websockets' default 1 MiB limit applies), `nohup` and restart behaviour.

## Things I am unsure about

- The exact `chatdb.messages` schema is not in the repo (`schema.sql` only has `users` and `tokens`). The code assumes columns `sender`, `recipient`, `body`, `sent_at`, an auto id or defaults for anything else, and `body` large enough for the text. If `body` is `VARCHAR(n)` or the table is not `utf8mb4`, long or emoji messages may fail to insert. The failure is logged and the message is still delivered.
- The VM's Python and `websockets` versions. The code needs websockets >= 13 (`websockets.asyncio.server`, single-argument handler). An older version would fail at import.
- Whether "Invalid token" should pass through the API's own error text. I chose fixed messages (`Invalid token`, `Auth service unavailable`) rather than forwarding the API body, because the API can return `mysqli_error` text (W6). This does not change the v0 weaknesses the spec asks for.
- Whether a DB failure should block delivery. The spec does not say. I log the failure and keep relaying.
- On a second login the old connection stays open and can still send as that user. The guide only says the entry "is overwritten". Closing the old socket would be a design change, so I left it.
- `/whoami` runs in a thread (`asyncio.to_thread`) instead of blocking the event loop. The guide says the blocking call is acceptable for v0 and gives `to_thread` as the fix. I used it because this is not a security control, just normal async code.
