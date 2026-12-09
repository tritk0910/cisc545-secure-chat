# File service, hybrid version (rubric criterion 4)

Base: Human v1 (`v1/file_service/file_server_v1.py`). Added: the parts of AI v1 (`ai/file_service_v1/file_server_v1.py`) that fix problems Human v1 still had. Each added block is marked `[from AI v1]` in the code.

Assembled by Claude (Dec 8, at Ryan's request). Claude also proposed which parts to take, based on the Dec 7 side-by-side attack results (HUMAN_VS_AI.md section 3b). Ryan's review of each row (keep / drop, his reason): to do.

## What was taken from each side, and why

| Part | Taken from | Why |
|---|---|---|
| uuid names on disk, `"xb"` create-only (W10, W15) | Human v1 | already blocks traversal and overwrite; short and easy to explain |
| `WHERE owner = %s` on LIST and DOWNLOAD (W11) | Human v1 | same fix in both; Human version is simpler |
| 10 MB cap, body read in one call (W12) | Human v1 | with a 10 MB cap, reading in one call is fine; AI's chunked streaming adds code without a security gain here |
| Re-upload: new row, newest wins | Human v1 | works; AI's UNIQUE + replace is nicer but needs a different table design |
| Hard-coded config | Human v1 | matches the other lab services; env vars are convenience, not security |
| `readline(MAX_HEADER + 1)`, "header too long", close | AI v1 | fixes A1: one client could fill the RAM with an endless header line before auth |
| decode UTF-8 explicitly, answer "bad json" | AI v1 | fixes A7: invalid UTF-8 used to drop the connection with no reply |
| 30 s idle timeout (`settimeout` in `setup`) | AI v1 | a client that connects and sends nothing can no longer hold a thread forever |
| size checked before the token on UPLOAD, bool size rejected | AI v1 | a 10 GB header is refused without a `/whoami` call to vm1 |
| delete the stored file if the DB insert fails | AI v1 | no orphan files on disk without a DB row |
| control characters rejected in filenames | AI v1 | a newline in a filename could forge lines in the server log (A10); log line now uses `repr()` |
| storage folder created with mode 0700 | AI v1 | stored files not readable by other users on vm2 |

## Run beside the others (vm2)

- Port 9003, table `files_hybrid`, folder `~/storage_hybrid`, token check against Human v1 API (vm1:8081).
- Schema: `sudo -u postgres psql -d filedb < ~/cisc545-secure-chat/hybrid/file_service/schema_hybrid.sql`, then grant to `filesvc` (see LAB_SETUP.md).
- Start: `nohup ~/venv/bin/python hybrid/file_service/file_server_hybrid.py > ~/file-hybrid.log 2>&1 &`

## Tests

- Local, with stubbed DB and API (Dec 8, Claude): upload/download, A1 64 KiB line → "header too long", A7 invalid UTF-8 → "bad json", 10 GB size refused with 0 `/whoami` calls, bool size, newline in filename, DB failure leaves no file, idle connection closed after the timeout, bad token. All PASS.
- On the VMs: `test_files_v1.py` now includes target `hybrid` (9003). Result: to fill in.
