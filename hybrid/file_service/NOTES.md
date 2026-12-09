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
- On the VMs (Dec 8, `test_files_v1.py` from the laptop, same run as v0 / Human v1 / AI v1):

| Test | Human v1 (9001) | AI v1 (9002) | Hybrid (9003) |
|---|---|---|---|
| W15 demo3 uploads demo2's name | `demo2 original` | `demo2 original` | `demo2 original` |
| W11 demo3 LIST / DOWNLOAD demo2's file | 0 rows / `not found` | 0 rows / `not found` | 0 rows / `not found` |
| W10 DOWNLOAD `../../../etc/passwd` | `not found` | `not found` | `not found` |
| W10 UPLOAD `../../../tmp/evil_test.txt` | `bad filename` | `invalid filename` | `bad filename` |
| W12 10 GB header | `file too large` | `too large` | `file too large` |
| A1 64 KiB line, no newline | `bad json` (whole line read) | `header too long` | `header too long` |
| A7 invalid UTF-8 header | connection closed, no reply | `invalid JSON` | `bad json` |

Hybrid blocks everything Human v1 blocks and also closes A1 and A7, matching AI v1. Not re-run on the VMs (local stub tests only): idle timeout, DB-failure cleanup, control characters in filenames.

Deploy note: the first `git pull` on vm2 failed (divergent branches). vm2 held two local copies of the AI commits with different hashes; `git diff --stat origin/main HEAD` showed only the 3 hybrid files, so vm2 was reset to `origin/main` (`72dc036`).
