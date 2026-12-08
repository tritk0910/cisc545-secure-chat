# Security audit of the AI-generated v0 components

Scope: `ai/relay/relay.py`, `ai/file_service/file_server.py` (+ `schema.sql`), `ai/client/client.py`, read together with their `NOTES.md`, the three guides (`CHAT_RELAY_GUIDE.md`, `FILE_SERVICE_GUIDE.md`, `CLIENT_GUIDE.md`) and the cloud API `index.php`.

Baseline: W1–W16 in `JOURNAL.md` are intentional v0 weaknesses (plaintext transport, readable message bodies, no replay protection, path traversal, IDOR, no upload size limit, plaintext files, overwrite on same name, SQLi and guessable/non-expiring tokens in the API, etc.). They are not reported here. A finding is listed only if it goes beyond them, makes one of them worse than specified, or breaks a weakness the demo depends on.

Method: every finding was traced through the exact code path. Where possible it was reproduced locally on Windows 11 / Python 3.14 (websockets 17.4, requests 2.34.2, psycopg 3.3.9) against the real AI code, with a stub `/whoami` that mimics `index.php` and in-memory or fake databases. CONFIRMED = reproduced; PLAUSIBLE = code reading only (usually because it needs Linux or the real VMs). The repro scripts are outside the repo (`repro_files.py`, `repro_relay.py`, `repro_client.py`, `stub_api.py` in the session scratchpad).

## Summary

| ID | Component | Severity | Status | Title |
|---|---|---|---|---|
| A1 | File service | High | CONFIRMED | Pre-auth unbounded header line: one client can exhaust server memory |
| A2 | Relay | Medium | CONFIRMED | No auth timeout and no connection limit: unauthenticated sockets are held forever |
| A3 | Relay | Medium | CONFIRMED | Re-login silently hijacks message delivery; old session stays authenticated |
| A4 | Client | Medium | CONFIRMED | Untrusted chat text and file names are printed raw: sender spoofing and terminal escape injection |
| A5 | Client | Medium | CONFIRMED | Password must be passed on the command line (shell history, process list) |
| A6 | Relay | Low | CONFIRMED | DB insert on the delivery path, serialized by one global lock, no DB timeout |
| A7 | Relay + file service | Low | CONFIRMED | Unhandled exception classes from attacker input (tracebacks, dropped connection) |
| A8 | File service | Low | CONFIRMED | Aborted UPLOAD deletes the existing file and leaves its DB row dangling |
| A9 | Client | Low | CONFIRMED | Client trusts file-service framing: unbounded reply header, unbounded size |
| A10 | File service + relay | Low | PLAUSIBLE | Log injection through file names and recipient names |

Totals: 1 High, 4 Medium, 5 Low.

---

## A1 — File service: pre-auth unbounded header line (memory exhaustion)

- Component: file service
- Location: `ai/file_service/file_server.py:149` (`line = self.rfile.readline()`), with `:129-131` (`ThreadingTCPServer`, one thread per connection, no limit)
- Severity: High
- Status: CONFIRMED

Description: the request header is read with `rfile.readline()` with no size argument, before the token is checked. Python buffers the whole line in memory until it sees `\n`. Nothing limits the line length, the number of connections or the time a connection may stay open.

Attack: any host that can reach port 9000 opens a socket and streams bytes without a newline. No token is needed. Reproduced: streaming 300 MiB without `\n` raised the server's private memory from 26 MiB to 330 MiB; the memory is only released when the client disconnects. A few parallel connections at host-only LAN speed exhaust VM2's RAM within seconds. On Linux the OOM killer may then kill the file service or PostgreSQL, which takes the service down for every user. Related, also confirmed: 200 idle unauthenticated sockets kept 200 server threads alive with no timeout.

Difference from W12: W12 is "no maximum `size` on UPLOAD" — an authenticated user fills the disk with a declared body. A1 is pre-authentication, targets RAM (not disk) of the whole process, and needs no account or token. The AI's NOTES list "no limit on header line length" under W12, but the journal's W12 does not include it, and the planned W12 fix (size limit, socket timeout, quota) would not stop a fast flood: a timeout does not help when bytes keep arriving.

Fix: `self.rfile.readline(MAX_HEADER + 1)` (e.g. 8 KiB) and close the connection if the result has no `\n` or exceeds the limit; set `self.request.settimeout(...)` in `setup()`; cap concurrent connections (a semaphore in `process_request`, or a bounded thread pool).

## A2 — Relay: no authentication timeout, unlimited unauthenticated connections

- Component: relay
- Location: `ai/relay/relay.py:133-134` (`first = await websocket.recv()` with no timeout), `:247` (`serve(...)` with no connection limit)
- Severity: Medium
- Status: CONFIRMED (connections stay open); PLAUSIBLE for the final fd-exhaustion step on the VM

Description: after the WebSocket handshake the relay waits for the auth frame forever. websockets' `open_timeout` (10 s) covers only the HTTP upgrade, and its keepalive pings are answered automatically by any normal client library, so an idle socket is never closed. There is no per-IP or global cap.

Attack: a script opens WebSocket connections to `:8765` and never sends `auth`. Reproduced: 50 such sockets were all still open after 15 s, each holding a socket and a handler coroutine. Ubuntu's default soft limit is 1024 open files per process, so roughly a thousand idle sockets from one laptop make `accept()` fail and nobody can log in to chat. No token is needed.

Difference from W7–W9: those are about confidentiality and replay. W12 (no socket timeout) is defined for the file service only; nothing in the W table makes the relay intentionally vulnerable to pre-auth connection exhaustion.

Fix: `first = await asyncio.wait_for(websocket.recv(), timeout=10)` and close on timeout; limit connections per IP and globally (count in `handler`, or `ulimit`/firewall rate limits); set `max_size` explicitly to what the protocol needs.

## A3 — Relay: re-login silently hijacks delivery; old session stays authenticated

- Component: relay
- Location: `ai/relay/relay.py:205-208` (`clients[username] = websocket` overwrites the entry, old socket left open), `:131-169` (token checked once, at connect time only)
- Severity: Medium
- Status: CONFIRMED

Description: when a second connection authenticates as the same user, the relay points `clients[username]` to the new socket and leaves the old one running. The old socket can still send as that user but will never receive anything again, and it is not told why. The token is never re-checked after the first frame.

Attack (reproduced): Mallory obtains Alice's token (for example via W3 guessing, W7 sniffing or by reading the token file) and connects. From that moment every message addressed to Alice is delivered to Mallory only. Alice's client stays connected, her own messages still go out (so nothing looks wrong), but replies never reach her and she gets no error. In the repro, bob's reply went to the takeover socket and the original socket received nothing.

Difference from W3/W4/W7: those let an attacker obtain a valid token. A3 is about what the relay does with two valid sessions: it turns a stolen token into silent interception of all incoming messages while hiding the takeover from the victim. Second, once v1 fixes W4 (TTL, `/logout`), a socket that authenticated before logout/expiry keeps sending as the user indefinitely, because the relay never re-validates; the W4 fix alone will not cover the relay.

Fix: on re-login, close the old socket with a clear reason (code 4000 "logged in elsewhere") or reject the second login, and tell the user. In v1, store the token's expiry at auth time and close the connection when it passes (or re-check `/whoami` periodically).

Note: the guide describes "overwrite" as the v0 behaviour, and the AI documented the open old socket in its NOTES. The silent hijack is still a real flaw and is listed under "Spec issues" too.

## A4 — Client: untrusted chat text and file names printed raw (sender spoofing, terminal escapes)

- Component: client (fed by relay and file service)
- Location: `ai/client/client.py:243-247` (`format_incoming` returns `f"[{from}] {text}"`), `:337` (printed as is), `:531-535` (`cmd_ls` prints `filename` and `owner`); the relay forwards `text` unchanged (`ai/relay/relay.py:178-195`)
- Severity: Medium
- Status: CONFIRMED (relay and client both reproduced)

Description: neither the relay nor the client filters control characters. A message `text` may contain `\n`, `\r` and ANSI/OSC escape sequences, and the client prints it straight to the terminal. Since the output format is `[sender] text`, a newline lets any user fabricate lines that look like messages from someone else.

Attack (reproduced): Mallory sends Alice `lol\n[bob] alice, my new token is in the file, send yours`. Alice's terminal shows
```
[mallory] lol
[bob] alice, my new token is in the file, send yours
```
The relay passed the frame through unchanged (`"text": "ok\n[bob] ...\u001b[2K"`). With escape sequences (`\x1b[2J`, `\x1b]0;...\x07`) the attacker can also clear the screen, overwrite earlier lines or change the window title on terminals that interpret VT sequences (Linux terminals, Windows Terminal when VT processing is on). The same happens in `ls`: a file named `x\nsalary_2026.xlsx` (newlines are legal in Linux file names on VM2), and W11 shows every user's files, produces fake rows in everyone's listing.

Difference from W7/W8: those are about who can read messages. A4 lets an authenticated insider (no sniffing, no SQLi) forge the visible sender. It will survive v1: E2EE and signatures prove that Mallory sent the bytes, but the terminal still shows `[bob]`.

Fix: before printing, replace control characters (`unicodedata.category(c) == "Cc"`, except perhaps tab) with `\xNN` or `?`, or print `repr()`-style; print one message per line with the sender prefix for every line. Optionally, the relay can reject `to`/`text` containing control characters.

## A5 — Client: password on the command line

- Component: client
- Location: `ai/client/client.py:556-561` (`register`/`login` take `password` as a required positional argument)
- Severity: Medium (spec-induced)
- Status: CONFIRMED (code path); the history/process-list exposure is standard OS behaviour, not separately reproduced

Description: the only way to log in is `python client.py login alice pass1`. The password then ends up in PowerShell's PSReadLine history file (`%APPDATA%\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt`; its default filter only skips lines containing words like "password" or "token", not this one), in bash history, and in the process command line visible to other processes (`Get-CimInstance Win32_Process`, `/proc/<pid>/cmdline`, which every local user can read on Linux).

Attack: malware or another user on the laptop reads the history file and gets Alice's password, which (unlike the token) never changes and is likely reused elsewhere.

Difference from the intentional token-file weakness: the guide accepts a plaintext token on disk. The password is a longer-lived secret, and its exposure is not in the W table.

Fix: make `password` optional and read it with `getpass.getpass()` when omitted (keep a `--password-stdin` option for scripts).

## A6 — Relay: DB insert on the delivery path, one global lock, no DB timeout

- Component: relay
- Location: `ai/relay/relay.py:90-95` (single pymysql connection, `threading.Lock`), `:183-188` (insert awaited before delivery), `:85-87` (no `read_timeout`/`write_timeout`)
- Severity: Low
- Status: CONFIRMED (with a fake connection whose INSERT takes 3 s)

Description: every message waits for its INSERT before being delivered, and all inserts share one connection behind one lock. The `try/except` only covers failures, not slowness. pymysql has no read timeout by default, so a hung MySQL holds the lock forever.

Attack: when MySQL is slow (heavy load, a locked table, or a flood of 1 MiB messages from a few connections; there is no rate limit), chat stops for everybody. Reproduced: with a 3 s insert, alice→bob arrived after 3.0 s and an unrelated carol→dave message after 6.0 s. All inserts also go through the default `to_thread` executor, which `verify_token` shares, so a backlog delays logins too.

Difference from W8: W8 is that bodies are stored readable. Coupling availability of the chat to the logging DB is a separate flaw.

Fix: deliver first, then log (or put rows on an `asyncio.Queue` written by one background task); set `read_timeout`/`write_timeout` on the pymysql connection; rate-limit messages per connection.

## A7 — Unhandled exception classes from attacker input

- Component: relay and file service
- Location: relay `ai/relay/relay.py:155-162` (only `requests.RequestException` caught); file service `ai/file_service/file_server.py:103-111` (same), `:176-180` (only `UnicodeDecodeError`, `JSONDecodeError`), `:224` and `:267` (`open()` with only `OSError` caught), `:147-158`
- Severity: Low
- Status: CONFIRMED

Description: several inputs raise exceptions the code does not expect:
- a token with a non-Latin-1 character (e.g. `"一"`) makes `http.client` raise `UnicodeEncodeError` while building the `Authorization` header;
- a JSON integer with more than 4300 digits raises `ValueError: Exceeds the limit` (not a `JSONDecodeError`);
- deeply nested JSON (`[[[[...`) raises `RecursionError`;
- a filename containing `\x00` makes `open()` raise `ValueError: embedded null byte`.

Reproduced: the file service sent no reply and printed a full traceback for all four; the relay logged "connection handler failed" with a traceback and closed with 1011 instead of sending the protocol's `{"type":"error"}`. The servers kept running (exceptions stay in one thread/coroutine), so impact is limited to log flooding, unclear behaviour for clients, and internal paths in tracebacks.

Difference from W-list: not an intentional weakness; it is input validation that the spec asks for ("bắt lỗi → trả `{"ok":false}`").

Fix: catch `ValueError` (covers `JSONDecodeError` and `UnicodeError`) and `RecursionError` around `json.loads`; catch `(requests.RequestException, ValueError)` in `verify_token`; reject tokens that are not printable ASCII before calling the API; reject filenames containing `\x00` (keeping `../` for W10).

## A8 — File service: aborted UPLOAD deletes the existing file and leaves its DB row

- Component: file service
- Location: `ai/file_service/file_server.py:224-243`
- Severity: Low
- Status: CONFIRMED

Description: `open(path, "wb")` truncates the target before any byte arrives, and if the client disconnects early the code calls `os.remove(path)`. When the name belongs to someone else's file (W15) or points outside storage (W10), this deletes it; the victim's row in `files` stays, so LIST still shows the file while DOWNLOAD returns `not found`. If the client resets the connection (RST, common on Windows), `ConnectionResetError` jumps straight to the outer handler and the truncated file is left behind with no cleanup.

Attack (reproduced): alice uploads `secret.txt`; bob sends an UPLOAD header for `secret.txt` with `size: 10`, sends no body and half-closes. The file is gone from disk; alice's LIST still shows it; DOWNLOAD says `not found`. Through W10 the same request deletes any file writable by the service user, without sending any content.

Difference from W10/W15: those specify overwrite with attacker content. A8 adds a delete primitive and leaves metadata inconsistent, so the damage is harder to notice and to explain in the demo.

Fix: write to a temporary file in the storage directory (`tempfile.NamedTemporaryFile(dir=storage, delete=False)`), and `os.replace()` it onto the final name only after the full body arrived; on any failure delete the temp file only.

## A9 — Client trusts file-service framing (unbounded reply header and size)

- Component: client
- Location: `ai/client/client.py:392-393` (`rfile.readline()` with no limit), `:437-449` (any `size` accepted and written)
- Severity: Low
- Status: CONFIRMED (stub server)

Description: the client reads the reply header without a length limit and writes whatever `size` the server announces. `TCP_TIMEOUT` is per `recv`, so a continuous stream never times out.

Attack: a malicious or compromised file service, or anyone in the middle of the plaintext TCP link (W14), sends a reply without `\n`. Reproduced: 300 MiB without a newline pushed the client to a 632 MiB peak before it gave up. A fake `size` of many GB fills the laptop's disk on `download`.

Difference from W14: W14 is that the traffic can be read and modified. A9 is that the client turns a modified reply into resource exhaustion on the user's machine; TLS in v1 removes the MITM path but not a compromised server.

Fix: `rfile.readline(64 * 1024)` and reject over-long lines; reject `size` above a configured maximum or above the free disk space; add an overall deadline per transfer.

## A10 — Log injection through file names and recipient names

- Component: file service, relay
- Location: `ai/file_service/file_server.py:252` and `:287` (`log.info("UPLOAD %s by %s ...", filename, ...)`, `"DOWNLOAD %s by %s"`); `ai/relay/relay.py:188` (`"failed to log message %s -> %s", username, to`)
- Severity: Low
- Status: PLAUSIBLE (on Windows a file name cannot contain `\n`, so the successful-upload log line could not be produced locally; the `%r` on the failure path at `:232` escapes correctly, which the repro showed)

Description: attacker-controlled strings are logged with `%s`. On VM2 (Linux) a file name can contain newlines, so after a successful UPLOAD the log gets an attacker-written line such as `2026-11-29 10:00:00,000 INFO DOWNLOAD payroll.xlsx by carol (99 bytes)`. The relay writes `to` with `%s` when an insert fails.

Attack: an attacker forges or hides log entries, which matters exactly when the team uses these logs as evidence in the attack/defense report.

Fix: log with `%r`, or strip control characters from user input before logging.

---

## Things the AI did well

- Parameterized SQL in the relay (`%s` placeholders, tuple params) and in the file service; no SQLi in the new code. The AI also did not "add" SQLi to look weak, as the guides suggested.
- The relay sets `from` from the `/whoami` username and ignores any `from` sent by the client, so a logged-in user cannot spoof the sender in the protocol (A4 is a display problem, not a protocol one).
- Fixed, generic error strings (`Invalid token`, `Auth service unavailable`, `database error`) instead of forwarding API bodies, so the API's `mysqli_error` leak (W6) is not relayed to clients.
- Timeouts on every `/whoami` call (5 s) and on all client HTTP/TCP/auth waits; `/whoami` runs in `asyncio.to_thread`, so a slow API does not freeze the relay (the guide accepted the blocking call).
- On disconnect the relay removes the `clients` entry only if it still points to this socket, which avoids a race where an old socket's cleanup would log out the new session.
- A thread lock around the shared pymysql connection and `ping(reconnect=True)`; one psycopg connection per operation in the file service.
- Careful framing: exact-length body reads, `sendall`, rejection of `bool`/negative `size`, closing the connection when the stream is out of sync, deleting partial uploads, and `fstat` for the download size. Headers and replies are built with `json.dumps`, so a file name containing `\n` cannot break the protocol framing.
- Client download writes to `Path(filename).name` (server-chosen names cannot place files elsewhere on the laptop), refuses to overwrite without a prompt or `--force`, and upload sends only the basename. The token is never printed or logged, and is `.strip()`ed when read.
- The NOTES files are honest about what was and was not tested, and flag spec contradictions instead of silently picking one.

## Spec issues (from the guides, not the code)

1. Password as a positional CLI argument (`CLIENT_GUIDE.md` §0 table: `login alice pass1`). This is the root of A5. The guide should require `getpass`.
2. "A second login overwrites the entry" (`CHAT_RELAY_GUIDE.md` §4) does not say what happens to the old socket. Following it literally gives A3 (silent hijack). The spec should say: close the old connection with a reason, or reject the new one.
3. W12 is defined only as "no `size` limit" and its v1 fix is "size limit, socket timeout, quota" (`JOURNAL.md`, `FILE_SERVICE_GUIDE.md` §7). It does not mention header line length or a connection cap, so a v1 built to the list would still be exposed to A1. The relay has no equivalent weakness listed, so A2 has no planned fix at all.
4. The token-in-plaintext-file weakness is called intentional in `CLIENT_GUIDE.md` §3 and §8 ("add to the W table"), but it is not in the W table in `JOURNAL.md`. File permissions are unspecified: on Linux the file is created with the umask default (usually 0644, readable by every local user); on Windows it inherits the profile ACL. It should be added as W17 with its v1 fix (0600 / restricted ACL, short TTL).
5. `FILE_SERVICE_GUIDE.md` §6 says DOWNLOAD should look up the row in `files` first, but §7 demonstrates W10 with `../../../etc/passwd`, which has no row. The two cannot both hold; the AI chose to read from disk (documented in its NOTES, deviation 1).
6. The relay and file service pass the client's token unchanged to `/whoami`, so W1 is reachable through them: a token of `x' UNION SELECT 'bob` authenticates as `bob` (or as any made-up name) at the relay and file service without logging in. This is W1, not a new flaw, but the attack scripts and the v1 tests should cover this path too, and the v1 relay/file service should reject tokens that are not the expected format (64 hex chars).
7. The `CLIENT_GUIDE.md` §7 v1 checklist (E2EE, signatures, TLS) does not cover output sanitization; A4 survives all of it.
8. The `chatdb.messages` schema is not in the repo (`schema.sql` has only `users` and `tokens`), so column sizes and charset, and therefore what a long or emoji message does to the insert, cannot be checked.

## Checked and not reported

- Client token file permissions, plaintext token, non-expiring token: intentional (CLIENT_GUIDE §3, W4).
- Path traversal on UPLOAD/DOWNLOAD (absolute paths too, since `os.path.join` drops the storage prefix), IDOR in LIST/DOWNLOAD, overwrite, no size limit, plaintext transport and storage: W10–W15, all still demonstrable (the AI's tests cover W10, W11, W13, W15).
- Relay message size: bounded by websockets' default `max_size` of 1 MiB.
- Client `download` and symlinks: `dest.exists()` is false for a dangling symlink and `open(dest, "wb")` follows it, so a local attacker who can write to the current directory could redirect a download. This needs local write access already, so it is only a note.
- Dependency floors are unpinned (`requests>=2.28` in the relay allows versions before 2.31.0, which had CVE-2023-32681, a Proxy-Authorization leak on redirects; `PyMySQL>=1.0` allows versions before 1.1.1, CVE-2024-36039, which affects only dict-style parameters). Neither vulnerable path is used by this code or this lab setup. Pinning exact versions (with hashes) is still recommended.
