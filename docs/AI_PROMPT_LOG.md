# AI prompt log

The AI part of the project redoes the same tasks with an AI tool and records every prompt. The rubric rewards finding real vulnerabilities in AI-generated code, so every AI output was reviewed and the findings recorded here.

Rules:
- One fixed tool (name, model and date recorded).
- Prompts pasted verbatim, not tidied up.
- AI code kept in its own `ai/` folder in the repository, never mixed with the human code.

Translation note: this log was kept partly in Vietnamese and translated into English on Dec 11 for submission. The prompts given to the AI agents (P01–P04, P06–P07) were written in English and are verbatim. Ryan's short chat requests in P05, P06 and P08 were in Vietnamese; they are kept verbatim with an English translation in brackets. Lines marked "[Dec 11]" were added at translation time to point to later results.

## Log

Tool / model for P01–P03: Claude Code (general-purpose subagents), model Claude Opus 5.5, run in parallel on 2026-11-29. Each subagent read only the guides in the project folder and `index.php`, with no access to the VMs. The code is in `ai/<component>/`. The prompts below are verbatim (machine paths kept as they were).

Shared part of all three prompts (verbatim, start of the prompt):
```
You are producing the AI-generated version of a component for a university secure-coding project (CISC 545, "Secure Distributed Chat and File Sharing System with E2EE: Attack and Defense"). The course requires an AI version of each component, to be compared with the student's hand-written version, so write the code yourself.
```
Shared constraints (summarised): write code only in `ai/<component>/` and touch nothing else; "This is v0: keep the intentional weaknesses ... Do not add hardening beyond the spec. Do not deliberately add other bugs either: just write it the way you normally would."; English comments; test locally against stub servers in a separate venv; a NOTES.md (deployment, tests, open questions); no commit/push, no SSH.

### P01: Chat relay v0
- Date: 2026-11-29
- Component prompt (verbatim):
  ```
  Component: chat relay v0 (Python, WebSocket), which will run on an Ubuntu VM (VM1, 192.168.56.11).
  Read first: CHAT_RELAY_GUIDE.md (spec, protocol, ports); JOURNAL.md (intentional v0 weaknesses W7–W9); cisc545_repo\index.php (the cloud API whose GET /whoami you call; error messages are English, e.g. {"error":"Missing token"}, success {"username": ...})
  - Follow the guide's protocol exactly (JSON messages with a "type" field: auth/auth_ok/error/msg), port 8765, bind 0.0.0.0, token check via GET http://127.0.0.1:8080/whoami with "Authorization: Bearer <token>", log each message to MySQL chatdb.messages (sender, recipient, body, sent_at) with pymysql, user chat / chatpass. Make API URL and DB settings overridable by environment variables.
  - This is v0: keep the intentional weaknesses the spec describes (plaintext ws://, server stores readable message bodies, no replay protection).
  ```
- Result: done in ~3 minutes. `ai/relay/relay.py` (259 lines), `test_relay.py` (17 tests, re-run by Claude: OK), NOTES.md. Not yet run on VM1 / real MySQL. Its own choices: calls /whoami through `asyncio.to_thread`; returns fixed error messages instead of passing API errors through (avoids leaking `mysqli_error`); parameterised INSERT; a duplicate login replaces the old connection as the receiver but does not close it.
- AI's own notes: the `chatdb.messages` schema is not in the repo; needs websockets ≥ 13 on VM1; websockets compresses frames by default, so the W7 sniff demo may need `compression=None`; port 8765 clashes with the human version (use `RELAY_PORT=8766`).
- Vulnerabilities found in the AI code: candidate at the time: an old connection that is not closed on a duplicate login can still send as that user. [Dec 11] Confirmed by the P04 audit as A3; the relay also has A2 and A6, and shares A7 and A10 with the other components. See `ai/AUDIT.md`.

### P02: File service v0
- Date: 2026-11-29
- Component prompt (verbatim):
  ```
  Component: file storage service v0 (Python, raw TCP), which will run on an Ubuntu VM (VM2, 192.168.56.12) with PostgreSQL.
  Read first: FILE_SERVICE_GUIDE.md (spec, framing protocol: one JSON header line {"type":"UPLOAD|DOWNLOAD|LIST",...} + "\n" + exactly `size` bytes, port 9000); JOURNAL.md (intentional v0 weaknesses W10–W15); PROJECT_SUMMARY.md (filedb schema: files(owner, filename, size, stored_path, uploaded_at); PostgreSQL user filesvc / filepass); index.php (cloud API; GET /whoami with Bearer token returns {"username": ...})
  - Follow the guide's protocol and behaviour exactly. Make the API URL (note: the API runs on VM1, so from VM2 it is http://192.168.56.11:8080), DB settings and storage directory overridable by environment variables.
  - This is v0: keep the intentional weaknesses the guide/journal list for v0.
  ```
- Result: done in ~4.5 minutes. `ai/file_service/file_server.py` (324 lines), `schema.sql` (adds an `id SERIAL` column), `test_file_server.py` (23 tests, re-run by Claude: OK), NOTES.md. Not yet run on VM2 / real PostgreSQL. Keeps W10–W15. Deviations from the guide: DOWNLOAD reads `storage/<filename>` directly without looking up the `files` table (so W10 can be demonstrated); JSON replies contain spaces; minimal checks on filename/size.
- AI's own notes: the `files` table on VM2 may lack the `id` column → upload error; if the file is written but the INSERT fails, the file is orphaned; one PostgreSQL connection per request; port 9000 clashes with the human version.
- Vulnerabilities found in the AI code: [Dec 11] see P04: A1 (High, unbounded header line before the token check) and A8, plus its share of A7 and A10.

### P03: CLI client v0
- Date: 2026-11-29
- Component prompt (verbatim):
  ```
  Component: Python command-line client v0, running on the student's Windows laptop. It talks to: the cloud API (HTTP, VM1 :8080: POST /register, POST /login -> {"token"}, GET /whoami with Bearer token), the chat relay (WebSocket, VM1 :8765) and the file service (raw TCP, VM2 :9000).
  Read first: CLIENT_GUIDE.md (main spec); CHAT_RELAY_GUIDE.md (relay protocol); FILE_SERVICE_GUIDE.md (file protocol); index.php (API, English error messages)
  - Hosts/ports configurable by CLI flags or env vars. Default hosts are the host-only IPs 192.168.56.11 / 192.168.56.12; the student also reaches the VMs over Tailscale (vm1 100.72.63.41, vm2 100.122.86.85), so make switching easy.
  - This is v0: plaintext HTTP/ws/TCP, no encryption; E2EE comes in v1.
  ```
- Result: done. `ai/client/client.py` (subcommands register/login/whoami/chat/upload/download/ls/config), `test_client.py` (30 tests with HTTP/WS/TCP stubs, re-run by Claude), NOTES.md. Network chosen with `--net hostonly|tailscale` or `CHAT_NET`. Token stored in plaintext in `~/.securechat/token`.
- Contradictions in the guides that the AI found: default IPs (host-only vs Tailscale); duplicate-register message (guide "Username already exists" vs index.php "Existed username"); the relay guide's text says to send the bare token while its table uses `{"type":"auth"}`; LIST "my files" vs listing every user's files (W11); offline message format undefined.
- Vulnerabilities found in the AI code: [Dec 11] see P04: A4, A5, A9.

Fairness note for the comparison: the AI read the same detailed guides (protocol, list of intentional weaknesses) that Ryan used to write the human code. The comparison must say so.

### P04: Security audit of the AI code (2026-11-29)
- Tool: an independent Claude Code subagent (Claude Opus 5.5); read the code and reproduced findings locally with stubs; did not change the AI code.
- Result: `ai/AUDIT.md` (~3,600 words), reproduction scripts in `ai/audit_repro/`. 10 vulnerabilities beyond W1–W16: 1 High, 4 Medium, 5 Low; 9 CONFIRMED, 1 PLAUSIBLE.
  - A1 High (file service): unbounded `rfile.readline()` before the token check → one client without a token pushed server memory from 26 to 330 MiB; 200 hanging sockets hold 200 threads. Claude checked the code and confirmed it (file_server.py:149).
  - A2 Med (relay): no auth timeout, no connection limit.
  - A3 Med (relay): logging in again as the same user takes over message delivery; the old connection can still send and is not notified; the token is checked only at connect time.
  - A4 Med (client): text and file names printed unfiltered → forged "[bob] ..." lines and ANSI escape injection.
  - A5 Med (client): the password must be given on the command line (exposed in history / process list). This comes from the command table in CLIENT_GUIDE, so a human client following the guide would have it too.
  - A6–A10 Low: DB insert blocks message delivery; unhandled exceptions from malicious input; a cancelled UPLOAD deletes the file but keeps the row; client trusts the server's framing; log injection.
- Comparison note: A5 and some "spec issues" come from the guides, so they must also be checked against the human code.

### P05: Assembling the full human relay (2026-12-04)
- Tool: Claude Code (Claude Opus 5.5), main chat, not a subagent.
- Context: Ryan wrote relay steps 1–3 on vm1 and sent each piece to Claude for review (the bugs found are in JOURNAL 2026-12-04). After finding the double-login bug in test T10, Ryan asked:
  ```
  gửi lại cho tôi full code relay đi
  ```
  [Translation: "send me the full relay code again"]
- Result: Claude merged Ryan's code and the agreed fixes into one file: `verify_token` as a plain def + try/except, `reject()`, checks for JSON/dict/type/token, module-level `clients`, message forwarding, one session per user (store the new connection first, then notify + close the old one), `ConnectionClosed` handling (before auth, when sending to the target), env `RELAY_API_URL`/`RELAY_PORT`. Step 4 (DB) not included yet (left as TODO). Saved copy: `relay_human_assembled_dec4.py` (project folder).
- Claude's own check: ran it against a stub /whoami on the laptop (websockets 17.4): fake token, `hello`, `[1]`, alice→bob with `"from":"admin"` (bob sees from=alice), offline, junk after auth, alice logging in a second time (old connection gets "Logged in from another connection" + CLOSED, bob→alice reaches the new connection), closing the new connection → offline, dict holds only bob. All correct.
- Classification note for the report: from this version on, the "human" `relay.py` is a hybrid (logic, tests and bug finding by Ryan; review and file assembly by Claude). The report states this under criterion 4. The double-login bug corresponds to A3 in the AI audit: the AI version leaves the old connection open, this version closes it.
- P05 addition (Dec 4): Ryan asked "giờ làm nấc 4 ghi vào chatdb thế nào" [Translation: "how do I do step 4 now, writing to chatdb?"] → Claude gave a `save_message` function (pymysql, a new connection each time inside `asyncio.to_thread`, `%s` parameters, utf8mb4, catches `pymysql.MySQLError` so a DB error does not block delivery) and where to call it in place of the TODO. Not run (no MySQL on the laptop).
- P05 addition 2 (Dec 4): Ryan asked "Gửi cho một user đang offline vẫn tạo dòng mới trong db à" [Translation: "So sending to an offline user still creates a new row in the DB?"] → Claude explained that this comes from where `save_message` is called (before the offline check, as in the AI version) and proposed a `delivered BOOLEAN` column: send first, then save with the delivery result. Ryan questioning the design → evidence for criterion 4 (human oversight).

### P06 / P07: AI v1: cloud API and file service (2026-12-07)
- Tool: Claude Code, two general-purpose subagents in parallel (Claude Opus 5.5), same opening paragraph as P01–P03. Ryan asked: "bạn có thể làm bản AI v1 luôn không? để so sánh luôn" [Translation: "can you make the AI v1 as well? so we can compare them"].
- Fairness constraints in the prompt: same scope as Human v1 (API W1–W6 + W16; file service W10–W12 + W15; no TLS/E2EE/refresh/logout); start from v0 (`index.php` for the API, `ai/file_service` for the file service); read only `index.php`, `schema.sql`, `FILE_SERVICE_GUIDE.md`, and V1_DESIGN.md Sections 3 and 4; forbidden: JOURNAL, HUMAN_VS_AI, AI_PROMPT_LOG, PROJECT_SUMMARY, AUDIT.md, audit_repro, `v1/`. Coexistence settings: port 8082/9002, tables `*_aiv1`, `~/storage_aiv1`. "Do not deliberately add bugs; just write it the way you normally would."
- Full prompts and the AI's final reports, verbatim: `AI_PROMPTS_P06_P07.md` (extracted Dec 8 from the transcript).
- Result P06 (API): `ai/api_v1/index.php` 372 lines, `schema_v1.sql`, `test_api_v1.py` (42 tests), NOTES.md. The AI ran Docker itself (php:8.5-cli + mysql:8.4): 42/42 OK, timing 266.6 vs 266.3 ms. 7.7 min measured (the AI reported "about 25–30 minutes": wrong by ~4x). Only fix after its own test: removing `X-Powered-By`.
- Result P07 (file service): `ai/file_service_v1/file_server_v1.py` 477 lines, schema, 37 tests (Claude re-ran them: OK in 19.7 s), NOTES.md. ~7 min. Fixed A1 and A7 on its own initiative (it had not read AUDIT), added a 30 s timeout.
- Not run on the VMs yet at the time of this entry. [Dec 11] Deployed and attacked on Dec 7: all W fixes hold, A1/A7 handled; one deploy bug (API needed php mbstring, missing from the AI's NOTES). See JOURNAL 2026-12-07 and HUMAN_VS_AI.md.

### P08: Hybrid file service (2026-12-08)
- Tool: Claude Code (Claude Opus 5.5), main chat, not a subagent.
- Ryan asked (verbatim): "ok làm bản hybrid file service đi" [Translation: "ok, make the hybrid file service"] (after asking what "hybrid" means and how the project stood against the rubric).
- Input: Human v1 `v1/file_service/file_server_v1.py` as the base, AI v1 `ai/file_service_v1/file_server_v1.py` as the donor, the Dec 7 side-by-side attack results (HUMAN_VS_AI 3b).
- Output: `hybrid/file_service/file_server_hybrid.py` (port 9003, table `files_hybrid`, `~/storage_hybrid`, API 8081), `schema_hybrid.sql`, `NOTES.md` with the "part / taken from / why" table. Added from AI v1: header limit (A1), UTF-8 decode (A7), 30 s idle timeout, size check before the token, file removed on DB failure, control characters rejected in filenames (A10), storage dir 0700. Kept from Human: uuid + "xb", owner filter, 10 MB one-call read, newest-wins re-upload, hard-coded config.
- Claude's own check: 10 local tests with stubbed DB/API, all PASS. Not yet run on vm2 at the time. [Dec 11] Deployed on vm2 Dec 8 and re-tested (JOURNAL 2026-12-08; `hybrid/file_service/NOTES.md`).
- Who decided what: Claude wrote the file AND proposed the selection. Ryan's part: the base code (Human v1) and the request; the selection table in NOTES.md is to be reviewed by Ryan, with a keep/drop decision and reason for each row.
