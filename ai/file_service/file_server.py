"""File storage service v0 (AI-generated version) for CISC 545.

Raw TCP server, one JSON header line per request:

    C->S  {"type":"UPLOAD","token":"...","filename":"a.txt","size":123}\n  + exactly 123 bytes
    S->C  {"ok":true,"id":5}\n                     or {"ok":false,"error":"..."}\n
    C->S  {"type":"DOWNLOAD","token":"...","filename":"a.txt"}\n
    S->C  {"ok":true,"size":123}\n  + exactly 123 bytes
    C->S  {"type":"LIST","token":"..."}\n
    S->C  {"ok":true,"files":[{"filename":"a.txt","size":123,"owner":"alice"}]}\n

A connection may carry several requests in a row; the server keeps reading
headers until the client closes the connection.

THIS IS THE DELIBERATELY WEAK v0. Intentional weaknesses (see JOURNAL.md):
  W10 path traversal: filename is joined straight onto the storage directory
  W11 IDOR: DOWNLOAD/LIST ignore the owner
  W12 no upper limit on upload size, no socket timeout
  W13 files are stored as plaintext
  W14 plain TCP, no TLS
  W15 uploading an existing filename overwrites it, whoever owns it
Do not deploy outside the lab.
"""

import json
import logging
import os
import socketserver

import requests

log = logging.getLogger("file_server")

CHUNK = 64 * 1024


# ---------------------------------------------------------------------------
# Configuration (environment variables, with lab defaults)
# ---------------------------------------------------------------------------

def load_config():
    return {
        "host": os.environ.get("FILESVC_HOST", "0.0.0.0"),
        "port": int(os.environ.get("FILESVC_PORT", "9000")),
        "storage_dir": os.path.expanduser(os.environ.get("FILESVC_STORAGE", "~/storage")),
        "api_url": os.environ.get("FILESVC_API_URL", "http://192.168.56.11:8080"),
        "api_timeout": float(os.environ.get("FILESVC_API_TIMEOUT", "5")),
        "db": {
            "host": os.environ.get("FILESVC_DB_HOST", "localhost"),
            "port": int(os.environ.get("FILESVC_DB_PORT", "5432")),
            "dbname": os.environ.get("FILESVC_DB_NAME", "filedb"),
            "user": os.environ.get("FILESVC_DB_USER", "filesvc"),
            "password": os.environ.get("FILESVC_DB_PASSWORD", "filepass"),
        },
    }


# ---------------------------------------------------------------------------
# Metadata store (PostgreSQL in production, replaceable in tests)
# ---------------------------------------------------------------------------

class PostgresStore:
    """Stores file metadata in filedb.files.

    A new connection is opened per operation: the server is multi-threaded
    and psycopg connections should not be shared between threads without care.
    The load in this lab is tiny, so the extra connect cost does not matter.
    """

    def __init__(self, db_settings):
        self.db_settings = db_settings

    def _connect(self):
        import psycopg  # imported here so the module loads without the driver
        return psycopg.connect(autocommit=True, **self.db_settings)

    def add_file(self, owner, filename, size, stored_path):
        with self._connect() as conn:
            row = conn.execute(
                "INSERT INTO files (owner, filename, size, stored_path, uploaded_at) "
                "VALUES (%s, %s, %s, %s, NOW()) RETURNING id",
                (owner, filename, size, stored_path),
            ).fetchone()
        return row[0]

    def list_files(self):
        # v0 (W11): every user's files, no owner filter.
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT filename, size, owner FROM files ORDER BY uploaded_at, id"
            ).fetchall()
        return [{"filename": r[0], "size": r[1], "owner": r[2]} for r in rows]


# ---------------------------------------------------------------------------
# Authentication via the cloud API
# ---------------------------------------------------------------------------

def verify_token(api_url, token, timeout):
    """Return the username for this token, or None if it is not valid."""
    if not isinstance(token, str) or token == "":
        return None
    try:
        resp = requests.get(
            api_url.rstrip("/") + "/whoami",
            headers={"Authorization": "Bearer " + token},
            timeout=timeout,
        )
    except requests.RequestException as exc:
        log.warning("whoami call failed: %s", exc)
        return None
    if resp.status_code != 200:
        return None
    try:
        username = resp.json().get("username")
    except ValueError:
        return None
    return username if isinstance(username, str) and username else None


# ---------------------------------------------------------------------------
# TCP server
# ---------------------------------------------------------------------------

class CloseConnection(Exception):
    """Raised when the stream can no longer be framed correctly."""


class FileServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, address, storage_dir, store, api_url, api_timeout=5.0):
        self.storage_dir = storage_dir
        self.store = store
        self.api_url = api_url
        self.api_timeout = api_timeout
        os.makedirs(storage_dir, exist_ok=True)
        super().__init__(address, FileRequestHandler)


class FileRequestHandler(socketserver.StreamRequestHandler):

    def handle(self):
        peer = "%s:%s" % self.client_address[:2]
        log.info("connection from %s", peer)
        try:
            while True:
                line = self.rfile.readline()
                if not line:
                    break  # client closed the connection
                if not line.strip():
                    continue  # ignore blank lines between requests
                self.handle_request(line)
        except CloseConnection as exc:
            log.info("closing %s: %s", peer, exc)
        except (ConnectionError, OSError) as exc:
            log.info("connection error with %s: %s", peer, exc)
        log.info("disconnected %s", peer)

    # -- helpers -------------------------------------------------------------

    def send_json(self, obj):
        self.request.sendall((json.dumps(obj) + "\n").encode("utf-8"))

    def send_error(self, message):
        self.send_json({"ok": False, "error": message})

    def storage_path(self, filename):
        # v0 (W10): filename is used as-is, so "../" escapes the storage dir.
        return os.path.join(self.server.storage_dir, filename)

    # -- dispatch ------------------------------------------------------------

    def handle_request(self, line):
        try:
            header = json.loads(line.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            self.send_error("invalid JSON")
            return
        if not isinstance(header, dict):
            self.send_error("invalid JSON")
            return

        req_type = header.get("type")
        if req_type not in ("UPLOAD", "DOWNLOAD", "LIST"):
            self.send_error("unknown type")
            return

        owner = verify_token(self.server.api_url, header.get("token"), self.server.api_timeout)
        if owner is None:
            self.send_error("invalid token")
            if req_type == "UPLOAD":
                # The body may already be on its way; we will not read it,
                # so the stream is no longer in sync. Drop the connection.
                raise CloseConnection("invalid token on UPLOAD")
            return

        if req_type == "UPLOAD":
            self.do_upload(owner, header)
        elif req_type == "DOWNLOAD":
            self.do_download(owner, header)
        else:
            self.do_list(owner)

    # -- UPLOAD --------------------------------------------------------------

    def do_upload(self, owner, header):
        filename = header.get("filename")
        size = header.get("size")
        if not isinstance(filename, str) or filename == "":
            self.send_error("missing filename")
            raise CloseConnection("bad UPLOAD header")
        # bool is a subclass of int in Python, reject it explicitly.
        if not isinstance(size, int) or isinstance(size, bool) or size < 0:
            self.send_error("invalid size")
            raise CloseConnection("bad UPLOAD header")
        # v0 (W12): no maximum size is enforced.

        path = self.storage_path(filename)
        received = 0
        try:
            # v0 (W15): "wb" silently overwrites a file with the same name.
            with open(path, "wb") as f:
                while received < size:
                    chunk = self.rfile.read(min(CHUNK, size - received))
                    if not chunk:
                        break
                    f.write(chunk)
                    received += len(chunk)
        except OSError as exc:
            log.warning("cannot write %r: %s", path, exc)
            # The rest of the body is still unread, so we cannot continue.
            self.send_error("cannot store file")
            raise CloseConnection("write failed")

        if received < size:
            # Client disconnected in the middle of the body.
            try:
                os.remove(path)
            except OSError:
                pass
            raise CloseConnection("upload truncated (%d of %d bytes)" % (received, size))

        try:
            file_id = self.server.store.add_file(owner, filename, size, path)
        except Exception as exc:
            log.exception("DB insert failed: %s", exc)
            self.send_error("database error")
            return

        log.info("UPLOAD %s by %s (%d bytes) -> %s", filename, owner, size, path)
        self.send_json({"ok": True, "id": file_id})

    # -- DOWNLOAD ------------------------------------------------------------

    def do_download(self, owner, header):
        filename = header.get("filename")
        if not isinstance(filename, str) or filename == "":
            self.send_error("missing filename")
            return

        # v0 (W10, W11): no owner check, and the path is built from the raw
        # filename, so anything readable by the service user can be fetched.
        path = self.storage_path(filename)
        try:
            f = open(path, "rb")
        except OSError:
            self.send_error("not found")
            return

        with f:
            size = os.fstat(f.fileno()).st_size
            self.send_json({"ok": True, "size": size})
            sent = 0
            while sent < size:
                chunk = f.read(min(CHUNK, size - sent))
                if not chunk:
                    break
                self.request.sendall(chunk)
                sent += len(chunk)

        if sent < size:
            # File shrank while we were sending; the client expects `size`
            # bytes, so the stream is broken.
            raise CloseConnection("file shrank during download")
        log.info("DOWNLOAD %s by %s (%d bytes)", filename, owner, size)

    # -- LIST ----------------------------------------------------------------

    def do_list(self, owner):
        try:
            files = self.server.store.list_files()
        except Exception as exc:
            log.exception("DB query failed: %s", exc)
            self.send_error("database error")
            return
        log.info("LIST by %s (%d files)", owner, len(files))
        self.send_json({"ok": True, "files": files})


def main():
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    cfg = load_config()
    store = PostgresStore(cfg["db"])
    server = FileServer(
        (cfg["host"], cfg["port"]),
        cfg["storage_dir"],
        store,
        cfg["api_url"],
        cfg["api_timeout"],
    )
    log.info("file service v0 listening on %s:%d, storage=%s, api=%s",
             cfg["host"], cfg["port"], cfg["storage_dir"], cfg["api_url"])
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
