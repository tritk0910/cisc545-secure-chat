# File service v0 — AI-generated version: notes

Files in this folder:

| File | Purpose |
|---|---|
| `file_server.py` | the service (raw TCP, `socketserver.ThreadingTCPServer`, port 9000) |
| `schema.sql` | `CREATE TABLE IF NOT EXISTS files (...)` for PostgreSQL `filedb` |
| `requirements.txt` | `psycopg[binary]`, `requests` |
| `test_file_server.py` | local tests (stub `/whoami`, temp storage dir, in-memory DB) |

## Protocol (as implemented)

Every request is one JSON line ending in `\n`. Every response is one JSON line ending in `\n`.

| Direction | Header | Body after header |
|---|---|---|
| C→S | `{"type":"UPLOAD","token":"...","filename":"a.txt","size":123}` | exactly 123 bytes |
| S→C | `{"ok":true,"id":5}` / `{"ok":false,"error":"..."}` | none |
| C→S | `{"type":"DOWNLOAD","token":"...","filename":"a.txt"}` | none |
| S→C | `{"ok":true,"size":123}` | exactly 123 bytes |
| C→S | `{"type":"LIST","token":"..."}` | none |
| S→C | `{"ok":true,"files":[{"filename":"a.txt","size":123,"owner":"alice"}]}` | none |

Connection model: several requests per connection. The server reads headers in a loop until the client closes. Exceptions where the server answers and then closes the connection, because the unread upload body would desync the stream:
- UPLOAD with an invalid token (`invalid token`)
- UPLOAD with a missing filename or bad `size` (`missing filename`, `invalid size`)
- UPLOAD where the file cannot be opened for writing (`cannot store file`)
- client disconnects in the middle of an upload body (partial file deleted, no DB row, no reply)

Error strings: `invalid JSON`, `unknown type`, `invalid token`, `missing filename`, `invalid size`, `cannot store file`, `not found`, `database error`.

Framing: the header is read with `rfile.readline()`. The body is read with `rfile.read()` in 64 KB chunks until exactly `size` bytes have arrived (it handles both a body split over many TCP segments and a header that arrives glued to the start of the body). Responses and file data go out with `sendall()`.

## Configuration (environment variables)

| Variable | Default |
|---|---|
| `FILESVC_HOST` | `0.0.0.0` |
| `FILESVC_PORT` | `9000` |
| `FILESVC_STORAGE` | `~/storage` (expanded, created at startup if missing) |
| `FILESVC_API_URL` | `http://192.168.56.11:8080` (cloud API on VM1) |
| `FILESVC_API_TIMEOUT` | `5` seconds |
| `FILESVC_DB_HOST` / `FILESVC_DB_PORT` | `localhost` / `5432` (TCP, so password auth, not peer auth) |
| `FILESVC_DB_NAME` / `FILESVC_DB_USER` / `FILESVC_DB_PASSWORD` | `filedb` / `filesvc` / `filepass` |

## Deploy and run on VM2 (192.168.56.12)

```bash
# 1. copy the folder to VM2, e.g. ~/ai_filesvc/ (git pull, or scp from the laptop)
cd ~/ai_filesvc

# 2. dependencies in the existing venv
source ~/venv/bin/activate
pip install -r requirements.txt
mkdir -p ~/storage

# 3. table (only if it does not exist yet; check with: psql -h localhost -U filesvc -d filedb -c "\d files")
sudo -u postgres psql -d filedb -f schema.sql
#    or, if filesvc owns the schema:  psql -h localhost -U filesvc -d filedb -f schema.sql
#    (the GRANT lines then fail harmlessly or can be deleted)

# 4. run in the background
nohup ~/venv/bin/python ~/ai_filesvc/file_server.py > ~/ai_filesvc.log 2>&1 &

# check / stop
ss -ltnp | grep 9000
tail -f ~/ai_filesvc.log
pkill -f ai_filesvc/file_server.py
```

Port 9000 is the same port as the hand-written v0. Stop one before starting the other, or run this one on another port: `FILESVC_PORT=9001 nohup ~/venv/bin/python ...`.

If `sudo ufw status` is active: `sudo ufw allow 9000/tcp`.

The PHP API on VM1 must be running (`curl -s http://192.168.56.11:8080/whoami` from VM2 should print `{"error":"Missing token"}`).

## Manual test from VM1 or the laptop

Get a token:
```bash
curl -s -X POST http://192.168.56.11:8080/login -d '{"username":"alice","password":"..."}'
```

LIST with `nc` (the connection stays open, so add `-q 1` or press Ctrl+C after the reply):
```bash
printf '{"type":"LIST","token":"fake"}\n' | nc -q 1 192.168.56.12 9000     # {"ok": false, "error": "invalid token"}
printf '{"type":"LIST","token":"alice_1732..."}\n' | nc -q 1 192.168.56.12 9000
```

Binary round trip with a short Python snippet (run anywhere that reaches VM2):
```python
import json, socket, hashlib
TOKEN = "alice_..."; data = open("photo.png", "rb").read()
s = socket.create_connection(("192.168.56.12", 9000)); f = s.makefile("rb")
s.sendall((json.dumps({"type": "UPLOAD", "token": TOKEN, "filename": "photo.png", "size": len(data)}) + "\n").encode())
s.sendall(data); print(f.readline())
s.sendall((json.dumps({"type": "DOWNLOAD", "token": TOKEN, "filename": "photo.png"}) + "\n").encode())
hdr = json.loads(f.readline()); back = f.read(hdr["size"])
print(hashlib.sha256(data).hexdigest() == hashlib.sha256(back).hexdigest())
```

Then on VM2: `ls -l ~/storage/` and `psql -h localhost -U filesvc -d filedb -c "SELECT * FROM files ORDER BY uploaded_at DESC LIMIT 5;"`.

## Local tests

```
python -m unittest -v test_file_server.py
```
Result on Windows 11, Python 3.14.7, psycopg 3.3.9, requests 2.34.2: `Ran 23 tests in 13.6s  OK` (3 more runs also OK).

Covered:
- token check through a stub `/whoami` that mimics `index.php` (200 `{"username"}`, 401 `Missing token` / `Invalid token`); API down → `invalid token`
- invalid-token UPLOAD closes the connection and writes nothing
- binary round trip (~556 KB, all byte values) with matching SHA-256; zero-byte file
- framing: body split over two sends 1 s apart; header + body + next header in one `send`, body containing `\n`
- several requests on one connection; a slow upload does not block a second client
- invalid JSON / non-object JSON / unknown type / bad `size` / not found / directory name
- client disconnects mid-upload → partial file removed, no DB row
- the intentional weaknesses actually work: W10 (traversal read and write, kept inside the temp dir), W11 (bob lists and downloads alice's file), W13 (plaintext on disk), W15 (overwrite)
- environment variable overrides and defaults

Not covered:
- the real `PostgresStore` (SQL, `RETURNING id`, autocommit, grants). The tests replace it with `InMemoryStore`; the SQL has never run against PostgreSQL.
- the real PHP API and the network between VM1 and VM2
- Linux-specific behaviour (file permissions, `~` expansion for user `ryan`, `/etc/passwd` traversal). Tests ran on Windows only.
- W12 and W14 are present by construction (no size limit, no socket timeout, plain TCP), not tested.
- very large files (GB range) and many concurrent clients

## Intentional v0 weaknesses kept

- W10 path traversal: `os.path.join(storage_dir, filename)` with the raw filename, for both UPLOAD and DOWNLOAD.
- W11 IDOR: LIST returns every row; DOWNLOAD does not check the owner.
- W12 no `size` limit, no socket timeout, no limit on header line length.
- W13 files stored as plaintext.
- W14 no TLS.
- W15 same filename overwrites the file on disk; a second DB row is added, so LIST shows the name twice.

SQL is parameterised (as the guide decided for v0). The token goes into the `/whoami` call unchanged, so the cloud API's SQLi (W1) is reachable through this service too, but that is the API's weakness, not a new one.

## Things I am unsure about / deviations

1. DOWNLOAD reads `storage_dir/filename` straight from disk and does not look up the row in `files` first. The guide says "find the row by filename", but it also says W10 is demonstrated by downloading `../../../etc/passwd`, which has no row and would always be `not found` if the DB were consulted. I chose the behaviour that keeps W10 demonstrable. Side effect: a file placed in `~/storage` by hand is downloadable without a row, and the reported `size` is the size on disk, not the DB value.
2. Response JSON is produced with `json.dumps`, so it has spaces (`{"ok": true, "id": 5}`), not the compact form in the guide table. Any JSON parser accepts both; only exact string comparison would notice.
3. The schema adds an `id SERIAL PRIMARY KEY` column because the UPLOAD response returns `id`. PROJECT_SUMMARY lists only five columns. If the existing table on VM2 has no `id`, the INSERT ... RETURNING id fails (`database error`); add the column or recreate the table with `schema.sql`.
4. The `GRANT` lines in `schema.sql` assume a superuser creates the table and `filesvc` only uses it. Not verified against how the DB was set up on VM2.
5. If the DB insert fails after the file was written, the file stays on disk without a row. Not cleaned up.
6. Basic header validation (filename must be a non-empty string, size a non-negative integer) is there because without it the server would crash or mis-frame. It is not a size limit and does not touch W10–W15.
7. A new PostgreSQL connection is opened per request (simple and thread-safe). Fine for the lab, slow under load.
8. Tests were run on Windows only. Behaviour on Ubuntu (e.g. opening a directory raises `IsADirectoryError` instead of `PermissionError`) should be the same since both are caught as `OSError`, but this was not run on VM2.
