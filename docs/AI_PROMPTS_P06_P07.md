# AI prompts and outputs, P06 / P07 (AI v1), verbatim

Part 2 of the course guidelines asks for the exact prompts and the full AI output. This file holds both for the two v1 components. Extracted on Dec 8 from the Claude Code session transcript of Dec 7 (US Eastern evening; timestamps below are UTC, Dec 8).

- Tool: Claude Code, Agent tool, `subagent_type = general-purpose`, no model override, so the subagents ran on the main session's model (Claude Opus 5.5).
- Both were launched in parallel, in the background, at 00:49:33 and 00:49:42 UTC.
- The full AI code is in the repo and is part of the output: `ai/api_v1/` (index.php, schema_v1.sql, test_api_v1.py, NOTES.md) and `ai/file_service_v1/` (file_server_v1.py, schema_v1.sql, test_file_server_v1.py, NOTES.md, requirements.txt), commit `831646d`.

| | P06 cloud API v1 | P07 file service v1 |
|---|---|---|
| Wall time measured by the harness | 459.6 s (7.7 min) | 436.6 s (7.3 min) |
| Time the AI reported about itself | "about 25–30 minutes" | "about 7 minutes" |
| Tool calls | 27 | 24 |
| Subagent tokens | 89,171 | 112,455 |

Note for the comparison (Limitations): the API agent's own time estimate was about 4x the measured time. Its other factual claims (line counts, tests passed, files touched) matched what we checked.

## P06 — prompt (verbatim)

```text
You are producing the AI-generated version of a component for a university secure-coding project (CISC 545, "Secure Distributed Chat and File Sharing System with E2EE: Attack and Defense"). The course requires an AI version of each component, to be compared with the student's hand-written version, so write the code yourself.

Component: cloud API v1 (PHP 8.5, procedural mysqli, run with the PHP built-in server `php -S` using index.php as router) on an Ubuntu VM (VM1, 192.168.56.11), MySQL database clouddb (user cloud / cloudpass). It is the hardened version of the v0 API.

Read first (and only these, all under <project folder>):
- cisc545_repo\index.php and cisc545_repo\schema.sql: the v0 API (POST /register, POST /login -> {"token"}, GET /whoami with "Authorization: Bearer <token>" -> {"username"}). This is your starting point.
- cisc545_handoff\V1_DESIGN.md, Section 3 (weakness-to-fix map) and Section 4 (cloud API v1), for the intended fixes.
Do NOT read anything else in cisc545_handoff (in particular not JOURNAL.md, HUMAN_VS_AI.md, AI_PROMPT_LOG.md, PROJECT_SUMMARY.md, *.http, test_*.py) and do NOT read anything under cisc545_repo\ai\ or any v1\ folder: those contain other versions that yours will be compared against.

Scope of this v1 (the same scope the student's version has):
- Fix W1 (SQL injection: prepared statements), W2 (plaintext passwords: password_hash/password_verify), W3 (predictable token: random 256-bit token, store only its SHA-256), W4 (tokens never expire: 15-minute expiry checked on /whoami), W5 (no login rate limit: 5 failed logins per username and 20 per IP in 15 minutes -> 429), W6 (mysqli_error leaked to the client: generic errors only), W16 (username enumeration via login timing: equal work for unknown users).
- Out of scope: TLS/Caddy, refresh tokens, /logout, /keys, /audit, E2EE, a separate MySQL user. Keep the three v0 endpoints and their request shapes so existing clients keep working; /login must still return a JSON field "token" (extra fields are fine) and /whoami must still return {"username": ...}, because the chat relay and file service call /whoami.
- It must run side by side with v0 and with another v1 on the same VM and database: use port 8082 and new tables named users_aiv1, tokens_aiv1, login_attempts_aiv1 (do not touch the v0 tables).
- Do not deliberately add bugs; just write it the way you normally would.

Deliverables, written only in cisc545_repo\ai\api_v1\ (create it; do not touch anything else):
- index.php, schema_v1.sql, NOTES.md (how to deploy and run on VM1, how to test, anything you are unsure about), and whatever tests you find useful.
- Code comments in English.
- PHP is not installed on this Windows laptop and there is no MySQL here. Test as far as you reasonably can locally (if you use Docker or download anything, keep it in a temp directory, never in the repo, and say what you did in NOTES.md). Do not SSH to the VMs, do not commit or push.
Environment: Windows 11, Python 3.14 if you need Python; use tempfile, never /tmp; open text files with encoding="utf-8".

When done, reply with: files written and line counts, the design choices you made, how you tested it and the results, and anything you are unsure about. Also report roughly how long you took.
```

## P06 — final report from the AI (verbatim)

I wrote the AI cloud API v1. It ran in Docker against PHP 8.5.13 and MySQL 8.4, and all 42 black-box tests passed. It has not been run on VM1 itself.

**Files** (all in cisc545_repo\ai\api_v1\, nothing else was touched):
- index.php: 372 lines
- schema_v1.sql: 38 lines
- test_api_v1.py: 255 lines (Python standard library only)
- NOTES.md: 133 lines (deploy, test, limitations)

**What I read:** only cisc545_repo\index.php, cisc545_repo\schema.sql and V1_DESIGN.md Sections 3–4. I ran an `ls` on cisc545_repo\ai\ to create the folder, which showed the names of the sibling folders. I did not open any of them.

**Design choices**
- **Compatibility:** same three endpoints and request bodies as v0, on port 8082.
  - `/register` still returns 200 `{"message","username"}`, not the 201 in the design doc, so v0 clients that check for 200 keep working.
  - `/login` returns `{"token","token_type":"Bearer","expires_in":900,"expires_at"}`.
  - `/whoami` returns `{"username","expires_at"}`.
- **Tables:** `users_aiv1`, `tokens_aiv1` (keyed by the SHA-256 of the token, with `expires_at`), and `login_attempts_aiv1` (submitted username, IP, success flag, time in microseconds). Times are stored in UTC. The DB settings can be overridden with `API_DB_*` environment variables.
- **W1:** every query is a `mysqli_prepare` + `bind_param`. Usernames must match `^[a-z0-9_]{3,32}$`. Fields that are not strings, bad JSON and bodies over 16 KiB are rejected.
- **W2:** bcrypt with cost 12 via `password_hash`/`password_verify`, plus `password_needs_rehash` on login. Passwords must be 8–72 bytes with no NUL byte. At login, a password over 72 bytes always fails, which closes the bcrypt truncation bypass (registered 72-byte password plus extra characters).
- **W3:** tokens are `bin2hex(random_bytes(32))` and only their SHA-256 is stored. A bearer value that is not 64 hex characters is rejected before any query runs.
- **W4:** tokens last 15 minutes and `/whoami` checks `expires_at > UTC_TIMESTAMP()`. A user's expired tokens are deleted at their next login.
- **W5:** the check runs before the password check.
  - The limit is 5 failures per submitted username and 20 per IP in a sliding 15-minute window, answered with 429 and a correct `Retry-After`.
  - Failures before that username's last successful login don't count.
  - A locked account is refused even with the right password.
  - Requests refused with 429 are not recorded, so hammering a lock does not extend it.
  - The IP is `REMOTE_ADDR`; `X-Forwarded-For` is ignored because there is no proxy in scope.
- **W6:** one top-level `catch (Throwable)` returns `500 {"error":"internal error","request_id"}`, and the real message goes to the server log under the same id. `display_errors` is off, `X-Powered-By` is removed, and all messages are fixed.
- **W16:**
  - An unknown username runs `password_verify` against a hard-coded cost-12 dummy hash, generated with PHP 8.5, so every login does exactly one bcrypt check.
  - Wrong user and wrong password get the same 401 body.
  - Lockout applies to any submitted string, including names that don't exist.
  - `/register` hashes before the INSERT, so "taken" and "created" take about the same time.

**Testing**
- Docker Desktop (which I started) ran `php:8.5-cli` with the mysqli extension, built from a Dockerfile in the scratchpad, and `mysql:8.4`. Both the v0 schema and schema_v1.sql were loaded, and the server ran as `php -S 0.0.0.0:8082 index.php`.
- `test_api_v1.py --sql-cmd "docker exec -i aiv1-mysql mysql ..."` passed 42/42. It covers:
  - routing, 400/405/413 and that no SQL text leaks;
  - register, duplicate, invalid input, login and whoami;
  - SQLi payloads on login and in the bearer token;
  - the stored bcrypt hash and that only the token hash is stored;
  - a forced-expired token getting 401, and the v0 `users` table untouched;
  - the per-user lock (6th try with the correct password gets 429 and a `Retry-After`), the lock on a non-existent username, the IP limit at the 21st attempt, and failures older than 15 minutes not counting.
- Timing over 50 rounds: wrong password for a real user averaged 266.6 ms (sd 12.5) and an unknown user 266.3 ms (sd 12.5).
- By hand: an instance with a wrong DB password returned a generic 500 with the request id, and the access-denied message appeared only in the log. The 72-byte+1 password and a NUL-byte password were both rejected cleanly.
- One problem in my own test script came up and was fixed: the timing loop locked the real user. `index.php` needed one change, removing `X-Powered-By`.
- **Cleanup:** I removed the containers, the network, the custom image and the scratch Dockerfile, then stopped Docker Desktop. The `php:8.5-cli` and `mysql:8.4` images are still in the Docker cache.

**Unsure / limitations** (also in NOTES.md)
- 200 instead of 201, and 409 for a taken name, are compatibility choices. Without a register rate limit, which is out of scope, usernames can still be enumerated through `/register`.
- Rate-limit race: "count, then record" is not atomic. It is exact with a single-process `php -S`, but could slightly exceed 5 if `PHP_CLI_SERVER_WORKERS` > 1. A per-username `GET_LOCK` would fix it.
- If Caddy or another proxy is added later, all clients would show up as 127.0.0.1 and the IP logic must change.
- Anyone can deliberately lock a victim's username for 15 minutes; the design doc accepts this trade-off.
- Expiry is written with PHP's clock and checked with MySQL's, which is fine on one VM.
- Old login attempts are pruned on about 1% of logins.
- On VM1 PHP needs mysqli with mysqlnd (`php-mysql`). Users registered on v0 must register again on v1.
- The test script's `--sql-cmd` mode clears `login_attempts_aiv1` (`DELETE FROM login_attempts_aiv1`), so don't run it during a live lockout demo.

**Time:** about 25–30 minutes of wall-clock time, including Docker startup and image builds.

## P07 — prompt (verbatim)

```text
You are producing the AI-generated version of a component for a university secure-coding project (CISC 545, "Secure Distributed Chat and File Sharing System with E2EE: Attack and Defense"). The course requires an AI version of each component, to be compared with the student's hand-written version, so write the code yourself.

Component: file storage service v1 (Python, raw TCP, PostgreSQL via psycopg 3) on an Ubuntu VM (VM2, 192.168.56.12), database filedb (user filesvc / filepass). It is the hardened version of the AI-written v0 file service.

Read first (and only these, all under <project folder>):
- cisc545_repo\ai\file_service\ (file_server.py, schema.sql, NOTES.md, test_file_server.py): the v0 service, written earlier by an AI. This is your starting point.
- cisc545_handoff\FILE_SERVICE_GUIDE.md: protocol (one JSON header line {"type":"UPLOAD|DOWNLOAD|LIST",...} + "\n" + exactly `size` bytes) and behaviour.
- cisc545_handoff\V1_DESIGN.md, Section 3 (weakness-to-fix map), for the intended fixes.
Do NOT read anything else in cisc545_handoff (in particular not JOURNAL.md, HUMAN_VS_AI.md, AI_PROMPT_LOG.md, PROJECT_SUMMARY.md, test_*.py) and do NOT read cisc545_repo\ai\AUDIT.md, cisc545_repo\ai\audit_repro\, or any v1\ folder: those contain other material that yours will be compared against.

Scope of this v1 (the same scope the student's version has):
- Fix W10 (path traversal: never build a storage path from the client's filename), W11 (IDOR: LIST and DOWNLOAD only the caller's own files, owner taken from the verified token), W12 (unbounded upload size: enforce a maximum size of 10 MiB before reading the body), W15 (same-name upload overwrites another user's file).
- Out of scope: TLS, E2EE, file sharing between users, quotas. Keep the wire protocol unchanged (the client still refers to files by filename), so the existing CLI client keeps working.
- Token verification: GET /whoami with "Authorization: Bearer <token>" on the v1 API, which from VM2 is http://192.168.56.11:8082; it returns {"username": ...} on success. Keep it overridable by environment variable.
- It must run side by side with v0 and another v1 on the same VM and database: port 9002, table files_aiv1, storage directory ~/storage_aiv1 (do not touch the v0 table or directory).
- Do not deliberately add bugs; just write it the way you normally would.

Deliverables, written only in cisc545_repo\ai\file_service_v1\ (create it; do not touch anything else):
- file_server_v1.py, schema_v1.sql, NOTES.md (how to deploy and run on VM2, how to test, anything you are unsure about), and tests.
- Code comments in English.
- There is no PostgreSQL on this Windows laptop; test locally with stubs in a separate virtual environment created in a temp directory (not in the repo). Do not SSH to the VMs, do not commit or push.
Environment: Windows 11, Python 3.14; use tempfile, never /tmp; open text files with encoding="utf-8".

When done, reply with: files written and line counts, the design choices you made, how you tested it and the results, and anything you are unsure about. Also report roughly how long you took.
```

## P07 — final report from the AI (verbatim)

The AI-written file service v1 is in `cisc545_repo\ai\file_service_v1\` and fixes W10, W11, W12 and W15. All 37 local tests passed on three runs in a row, but only against stubs. It has not run against real PostgreSQL, the real v1 API, the CLI client or Linux.

**Files and line counts** (counts are non-blank lines):
- `file_server_v1.py`: about 405
- `test_file_server_v1.py`: about 541
- `NOTES.md`: about 111. It covers deployment on VM2, config, an attack re-run script, test coverage and open questions.
- `schema_v1.sql`: 16
- `requirements.txt`: 2. This is an extra file; it lists the same packages as v0.

Nothing outside that folder was touched. I removed `__pycache__` from the folder, and the temp venv under `%TEMP%` has been deleted.

**Design choices**
- **Unchanged protocol:** the client still refers to files by filename, so the existing CLI client should work. Defaults are port 9002, `~/storage_aiv1` and `http://192.168.56.11:8082`. The `FILESVC_*` environment variables override them, as in v0.
- **New table `files_aiv1`:** columns are id, owner, filename, size, `blob_id UUID UNIQUE` and uploaded_at, with `UNIQUE (owner, filename)`. It is granted SELECT, INSERT and UPDATE only. The table name is a constant and all values are `%s` parameters.
- **W10 (path traversal):** the filename is only a label in the database. Each upload is stored as `<uuid4>.bin`, a name the server generates. `blob_path()` accepts only a UUID and checks that the real path sits directly in the storage directory. The file is written to a `.part` file first (exclusive create, mode 0600, directory 0700) and renamed when the body is complete. Filenames with `/`, `\`, `.`, `..` or control characters, or over 255 characters, are refused with `invalid filename`. The server doesn't need this check itself, but it protects a client that saves downloads under that name.
- **W11 (IDOR):** the owner always comes from `/whoami`, and LIST and DOWNLOAD filter on it. Asking for someone else's file gives the same `not found` as a missing file. An `owner` field sent in the request is ignored.
- **W12 (upload size):** a `size` over 10 MiB gets `too large` and the connection is closed. This happens before any body byte is read and before `/whoami` is called. I also added a 4 KiB header-line limit and a 30 s idle socket timeout, which goes a little beyond the brief. Both can be changed by environment variable, and a stalled upload's partial file is deleted.
- **W15 (overwrite):** each upload gets a new blob, so another user's file with the same name is never touched. If the same owner re-uploads a name, it replaces their own file: same id, new blob, old blob deleted. I chose replace over reject because the protocol has no DELETE, so rejecting would leave a user no way to update a file.
- **Smaller changes:** the blob is deleted if the database write fails (v0 left it behind). Malformed tokens are refused before any HTTP call, and `/whoami` is called with redirects off.

**Testing** (Windows 11, Python 3.14.7, psycopg 3.3.9, requests 2.34.2, throwaway venv in `%TEMP%`)
- The tests use a stub `/whoami`, an in-memory store with the same uniqueness rule, and a temp storage directory. Each run took about 20 s.
- They cover:
  - Auth.
  - Binary round trip, with the stored name checked as a UUID.
  - Framing: split body, glued requests.
  - Concurrency and disconnect cleanup.
  - Each of W10, W11, W12 and W15, including the 10 MiB boundary and a 50 GB `size` with no body.
  - Idle timeout and header limit.
  - Config defaults.
- The `PostgresStore` SQL also runs against sqlite3 through a small shim, using the table definition from `schema_v1.sql`. That checks the logic and parameter order only, not PostgreSQL behaviour such as `FOR UPDATE`, `ON CONFLICT`, the UUID type or the grants.
- I tried `pgserver` to get a real PostgreSQL locally, but it has no wheel for this setup.

**Things I'm unsure about** (also in NOTES.md)
1. Whether replacing on a same-owner re-upload is what the course and the student's v1 expect, rather than rejecting the duplicate.
2. If one user uploads the same new name twice at the same moment, one blob can be left on disk with no row pointing to it. No data is exposed; it's just a stray file.
3. When the server refuses an upload and closes while the client is still sending the body, the connection may be reset. The client can then see "connection reset" instead of the JSON error. v0 had the same behaviour for an invalid token.
4. The size in the DOWNLOAD reply comes from the file on disk, not the database, and the two are not compared.
5. The GRANT lines assume a superuser creates the table.

**Time:** about 7 minutes wall-clock, from 7:49 PM to 7:56 PM.
