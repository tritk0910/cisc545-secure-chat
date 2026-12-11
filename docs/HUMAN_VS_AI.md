# Human vs AI comparison — CISC 545 Secure Chat (draft, Dec 7)

Draft for the report and slides. Numbers come from git (`origin/main`, commits `4cd087b` (AI v0) and `831646d` (AI v1) for the AI code), `ai/AUDIT.md`, `AI_PROMPT_LOG.md` and `JOURNAL.md`. Items marked "to check" are not verified yet.

## 1. What is compared

| Component | Human version | AI version |
|---|---|---|
| Cloud API v0 (PHP) | `index.php` (117 lines) | none; the AI components call it |
| Chat relay v0 (Python, WebSocket) | `relay/relay.py` (146 lines) | `ai/relay/relay.py` (259 lines) |
| File service v0 (Python, raw TCP) | `file_service/file_server.py` (153 lines) | `ai/file_service/file_server.py` (324 lines) |
| CLI client v0 | not written (dropped for time) | `ai/client/client.py` |
| Cloud API v1 | `v1/api/index.php` (215 lines) | `ai/api_v1/index.php` (372 lines) |
| File service v1 | `v1/file_service/file_server_v1.py` (200 lines) | `ai/file_service_v1/file_server_v1.py` (477 lines) |

AI: Claude Opus 5.5 subagents (Claude Code), one per component, Nov 29. Prompts are logged verbatim in `AI_PROMPT_LOG.md` (P01–P03).

Fairness notes, to state in the report:
- The AI read the same guides Ryan used (protocol, ports, and the list of intentional v0 weaknesses W1–W16). It did not have to design the protocol.
- The Human code is not "unaided". Ryan wrote every line from step-by-step skeletons with TODOs, and Claude reviewed each pasted version. The relay was finally assembled by Claude from Ryan's pieces (P05). In the report, call the Human versions "student-written with AI review" and the relay "hybrid".
- The AI code was tested only against local stubs, never on the VMs. The Human code ran on the real VMs.

## 2. Effort and process

| | Human | AI |
|---|---|---|
| Time, relay v0 | about one working day (Dec 4), 3 steps + DB step | about 3 minutes |
| Time, file service v0 | about one working day (Dec 6), 5 steps | about 4.5 minutes |
| Time, API v1 | one evening (Dec 6–7), 5 steps | 7.7 minutes measured by the harness, incl. Docker setup to test against real PHP 8.5 + MySQL 8.4 (the AI itself claimed "about 25–30 minutes", see AI_PROMPTS_P06_P07.md) |
| Time, file service v1 | about 2 hours (Dec 7) | about 7 minutes |
| Bugs hit while building (JOURNAL) | relay: 10 code bugs (e.g. `verify_token` returned the raw JSON, so a wrong token passed = auth bypass; `clients = {}` inside the handler; `json.load` on a str). File service: 7 (e.g. `b == ""` busy loop at 100% CPU, missing `wfile.write` in DOWNLOAD, `return` inside the loop). v1 API: 4 issues (lost `<?php`, lost router block, stale plaintext rows, unchecked token INSERT). v1 file service: 2 (wrong table, missing space in SQL) | none reported by the AI; 17 + 23 unit tests passed against stubs |
| Testing | manual: curl, REST Client `.http` files, Claude's throwaway scripts (`test_files.py`, `test_files_v1.py`) | unit tests with stub servers, written by the AI |
| Configuration | hard-coded hosts/ports | environment variables for API URL, DB, ports, storage dir |

Takeaway: the AI was about 100x faster and produced longer, more defensive code with its own tests. The Human code is shorter and was easier to explain line by line in review, but most bugs found during development were basic Python/PHP mistakes (types, indentation, missing calls) that the AI did not make.

## 3. Security: the AI audit findings applied to both versions

`ai/AUDIT.md` (independent Claude subagent, Nov 29) found 10 problems in the AI code beyond the intentional W1–W16. The same checks applied to the Human code:

| ID | Finding (AI audit) | AI v0 | Human v0 | Human v1 |
|---|---|---|---|---|
| A1 High | file service reads the header line with unbounded `readline()` before auth: one client can exhaust RAM | yes | yes, same code pattern | yes, still open (cheap fix: `readline(8192)`) |
| A2 Med | relay waits for the auth frame forever, no connection limit | yes | yes (`await websocket.recv()` without timeout) | no relay v1 |
| A3 Med | second login as the same user silently hijacks delivery; old socket stays authenticated | yes | no: the old connection is told and closed (found by Ryan's own test T10) | — |
| A4 Med | relay forwards control characters, client prints them raw (fake `[bob]` lines) | yes | relay part: yes (forwards `text` unchanged); no Human client | — |
| A5 Med | password on the command line | yes (spec-induced) | n/a, no Human client | — |
| A6 Low | DB insert before delivery, one global lock | yes | no: delivers first, then saves with a `delivered` flag, no global lock | — |
| A7 Low | unhandled exceptions from attacker input drop the connection | yes | yes: invalid UTF-8 in the header raises `UnicodeDecodeError`, not caught | yes, confirmed Dec 7 on port 9001 (connection closed, no reply) |
| A8 Low | aborted UPLOAD deletes the existing file but keeps its DB row | yes | no: body is read fully before the file is opened | no (uuid names, `"xb"`) |
| A9 Low | client trusts server framing | yes | n/a | — |
| A10 Low | log injection via file/recipient names | plausible | plausible (`print("upload:", owner, filename, ...)`) | plausible (same print) |

Human-only weakness the AI avoided:
- W12 in Human v0 is worse than specified. `self.rfile.read(size)` allocates the whole declared size in RAM, so a single 10 GB header makes the handler raise MemoryError (confirmed Dec 7). The AI streams the body to disk in 64 KiB chunks, so its W12 is "fill the disk", as the spec intended. Human v1 caps size at 10 MB before reading, so this is closed in v1. The trade-off: reading first is what protects Human code from A8.

Count (findings that apply): AI v0 10 of 10. Human v0: 5 (A1, A2, A4 relay part, A7, A10 plausible), plus the W12 RAM issue; A3, A6 and A8 avoided; A5 and A9 not applicable.

## 3b. v1 side by side: Human v1 vs AI v1 (Dec 7, both deployed and attacked from the laptop)

The AI v1 was produced the same way as AI v0 (prompts P06/P07 in the prompt log): fresh Claude Code subagents, same scope as Human v1 (API: W1–W6, W16; file service: W10–W12, W15; TLS and E2EE out of scope), starting from the v0 code. They were not allowed to read Human v1, the JOURNAL, AUDIT.md or this file.

| Point | Human v1 | AI v1 |
|---|---|---|
| A1 unbounded header line | still open | fixed without being told: `readline(4096 + 1)`, "header too long" |
| A7 invalid UTF-8 / bad JSON | drops the connection | fixed: catches `UnicodeDecodeError`, replies "invalid JSON" |
| Idle socket timeout | none | 30 s |
| UPLOAD size check order | after token check | before token check (no `/whoami` call for a 50 GB header) |
| Same owner re-uploads a name | new row, newest wins (`ORDER BY id DESC LIMIT 1`), old file kept | replaces own file (`UNIQUE (owner, filename)`), old blob deleted |
| Failed DB write after saving the file | orphan file left | blob deleted |
| Username / password rules | none | `^[a-z0-9_]{3,32}$`, password 8–72 bytes (closes bcrypt 72-byte truncation) |
| W6 errors | generic messages | generic messages + request id logged server-side, top-level `catch (Throwable)` |
| W5 lockout | 429 | 429 + `Retry-After`; failures before the last successful login are not counted |
| W16 timing | dummy hash | dummy hash; register also hashes before INSERT; measured 266.6 vs 266.3 ms (Docker, 50 rounds) |
| `/register` 409 enumeration | open | open (out of scope, both) |
| Tests | manual + laptop scripts against the VMs | 42 black-box tests (Docker PHP 8.5 + MySQL 8.4), 37 unit tests with stubs (re-run by Claude: OK) |

Deployment on the VMs (Dec 7): AI v1 API failed on first run: every `/login` returned 500 because `mb_substr()` needs the PHP `mbstring` extension, which the AI's Docker image had and vm1 did not (log: `Call to undefined function mb_substr()`). Its NOTES listed `php-mysql` but not `mbstring`. Fixed by installing the extension; the AI code was not changed. Human v1 had no such problem because it was written and tested on vm1.

Attack re-run from the laptop, same scripts for both (Dec 7):

| Test | Human v1 (8081 / 9001) | AI v1 (8082 / 9002) |
|---|---|---|
| W1 SQLi login / bearer | 401 / 401 | 401 `invalid credentials` / 401 |
| W3 token | 64 hex | 64 hex |
| W5 6 wrong + correct password | 401x5, 429 | 401x5, 429; correct password 429 + `Retry-After: 899` |
| W6 | generic errors, no `X-Powered-By` | 400 `invalid request`, no `X-Powered-By` |
| W16 timing (existing vs unknown) | ~0.30–0.43 s both | 0.31–0.36 s vs 0.32–0.33 s |
| W16 `/register` duplicate | 409 | 409 (both open) |
| W15 | `demo2 original` | `demo2 original` |
| W11 | 0 foreign rows, `not found` | 0 foreign rows, `not found` |
| W10 | `not found`, `bad filename` | `not found`, `invalid filename` |
| W12 10 GB header | `file too large` | `too large` |
| A1 64 KiB line, no newline | reads the whole line, then `bad json` (no limit) | `header too long` |
| A7 invalid UTF-8 | connection closed, no reply | `invalid JSON` |

AI v1 is longer (372 / 477 lines vs 215 / 200).

## 4. Intentional weaknesses W1–W16: fixed in Human v1

| W | Fix (Human v1) | Evidence |
|---|---|---|
| W1 SQLi | prepared statements | v0 login `demo2'#` + wrong password -> 200 token; v1 -> 401. v0 `Bearer ' OR '1'='1` -> 200 `alice`; v1 -> 401 |
| W2 plaintext passwords | bcrypt cost 12 | `users` shows `wonderland`; `users_v1` shows `$2y$12$...` |
| W3, W4 guessable, non-expiring tokens | `random_bytes(32)`, SHA-256 stored, 15 min TTL | 64-hex token; forced expiry -> 401 |
| W5 brute force | 5 failures / username, 20 / IP, 15 min sliding window | v1 `401 x5, 429 x2`; v0 `401 x7` |
| W6 error leaks | generic errors, `display_errors` off, no `X-Powered-By` | header gone on 8081, still on 8080 |
| W16 user enumeration (login timing) | dummy `password_verify` | before: ~0.32 s vs ~0.035 s; after: ~0.30–0.43 s both |
| W10 path traversal | uuid names on disk, path from DB, filename check | v0 reads `/etc/passwd`; v1 `not found`, `bad filename` |
| W11 IDOR | `WHERE owner = %s` on LIST and DOWNLOAD | v0 demo3 reads `demo2 private data`; v1 `not found`, 0 foreign rows |
| W12 no size limit | 10 MB cap before reading | v0 connection dropped (MemoryError); v1 `file too large` |
| W15 overwrite | uuid names, `"xb"` | v0 demo2 gets `demo3 OVERWROTE THIS`; v1 gets `demo2 original` |

Not fixed in Human v1 (limitations): W7 and W14 (no TLS), W8, W9 and W13 (no E2EE, no relay v1), `/register` 409 still enumerates usernames, a successful login does not reset the failure counter, no logout or refresh tokens.

## 5. Points for the slides

1. Speed vs understanding: AI ~3–5 minutes per component, Human ~1 day each, but every Human bug became a lesson recorded in the journal.
2. Same blind spots: both versions trust `readline()` without a limit (A1) and both crash on invalid UTF-8 (A7). Neither the AI nor the human thought of attacker-controlled bytes before the token check.
3. Where the human did better: the re-login handling (A3) came from Ryan's own test, and the delivery-then-save order (A6) came from Ryan questioning the design.
4. Where the AI did better: config via env vars, unit tests, streaming uploads (no RAM blow-up).
5. Human oversight was needed in both directions: Claude's review caught an auth bypass in the Human relay (`verify_token` returning raw JSON), and an independent AI audit found 10 issues in the AI code.

## 6. Still to do

- AI v1 deployed and attacked (Dec 7). Optional: an independent audit of AI v1 (like P04) to look for bugs beyond W/A.
- Cheap fixes in Human v1 file service: `readline(8192)` (A1) and catch `UnicodeDecodeError` / `ValueError` around `json.loads` (A7).
- To check: A10 on the Human file service (newline in a filename in the server log).

## 7. Hybrid file service (Dec 8, rubric criterion 4)

`hybrid/file_service/file_server_hybrid.py`, port 9003: Human v1 as the base plus the AI v1 parts that fix what Human v1 still had (A1 header limit, A7 UTF-8, idle timeout, size check before the token, cleanup on DB failure, control characters in filenames). Selection table with reasons: `hybrid/file_service/NOTES.md`. Assembled by Claude (P08); Claude also proposed the selection (from section 3b). Ryan's review of the selection: to do. Local stub tests: 10/10 PASS. Committed as `72dc036`.

VM attack re-run (Dec 8, `test_files_v1.py` from the laptop, one run for all four targets):

| Test | v0 (9000) | Human v1 (9001) | AI v1 (9002) | Hybrid (9003) |
|---|---|---|---|---|
| W15 | `demo3 OVERWROTE THIS` | `demo2 original` | `demo2 original` | `demo2 original` |
| W11 LIST foreign rows / DOWNLOAD | 15 / `demo2 private data` | 0 / `not found` | 0 / `not found` | 0 / `not found` |
| W10 DOWNLOAD `/etc/passwd` | `root:x:0:0:...` | `not found` | `not found` | `not found` |
| W10 UPLOAD `../../../tmp/...` | — | `bad filename` | `invalid filename` | `bad filename` |
| W12 10 GB header | connection dropped | `file too large` | `too large` | `file too large` |
| A1 64 KiB line | — | `bad json` (no limit) | `header too long` | `header too long` |
| A7 invalid UTF-8 | — | closed, no reply | `invalid JSON` | `bad json` |

Result: the hybrid keeps every Human v1 fix and closes A1 and A7 like AI v1, at 251 lines (Human v1 200, AI v1 477). Idle timeout, DB-failure cleanup and control characters were checked only with local stubs.
