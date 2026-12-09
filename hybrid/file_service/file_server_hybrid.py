# File service, hybrid version.
# Base: Human v1 (v1/file_service/file_server_v1.py, written by Ryan).
# Added from AI v1 (ai/file_service_v1/file_server_v1.py), each block marked "[from AI v1]":
#   - header line length limit            (fixes A1: unbounded readline before auth)
#   - invalid UTF-8 answered, not crashed  (fixes A7)
#   - 30 s idle timeout per connection     (a silent client cannot hold a thread forever)
#   - UPLOAD size checked before the token (no /whoami call for a 10 GB header)
#   - stored file removed if the DB insert fails (no orphan files)
#   - control characters rejected in filenames (log injection, A10)
# Kept from Human v1 on purpose: uuid names + "xb", owner filter, 10 MB cap read in one
# call, newest row wins on re-upload, hard-coded config (same as the other lab services).
import json
import os
import socket
import socketserver
import unicodedata
import uuid

import psycopg
import requests

STORAGE_DIR = os.path.expanduser("~/storage_hybrid")
DB_DSN = "host=127.0.0.1 dbname=filedb user=filesvc password=filepass connect_timeout=3"

HOST = "0.0.0.0"
PORT = 9003
API_URL = "http://192.168.56.11:8081"  # Human v1 API

MAX_SIZE = 10 * 1024 * 1024  # 10 MB, W12
MAX_HEADER = 4096            # [from AI v1] A1: longest header line we accept
IDLE_TIMEOUT = 30            # [from AI v1] seconds without data before we hang up


def list_files(owner):
    try:
        with psycopg.connect(DB_DSN, autocommit=True) as conn:
            rows = conn.execute(
                "SELECT filename, size, owner FROM files_hybrid WHERE owner = %s ORDER BY id",
                (owner,)
            ).fetchall()
            return [{"filename": f, "size": s, "owner": o} for f, s, o in rows]
    except psycopg.Error as e:
        print("db error:", e)
        return None


def find_file(owner, filename):
    try:
        with psycopg.connect(DB_DSN, autocommit=True) as conn:
            row = conn.execute(
                "SELECT stored_path FROM files_hybrid WHERE owner = %s AND filename = %s "
                "ORDER BY id DESC LIMIT 1",
                (owner, filename)
            ).fetchone()
            if row is None:
                return None
            return row[0]
    except psycopg.Error as e:
        print("db error:", e)
        return None


def save_file_record(owner, filename, size, path):
    try:
        with psycopg.connect(DB_DSN, autocommit=True) as conn:
            row = conn.execute(
                "INSERT INTO files_hybrid (owner, filename, size, stored_path) "
                "VALUES (%s, %s, %s, %s) RETURNING id",
                (owner, filename, size, path),
            ).fetchone()
            if row is None:
                return None
            return row[0]
    except psycopg.Error as e:
        print("db error:", e)
        return None


def verify_token(token):
    try:
        r = requests.get(
            f"{API_URL}/whoami",
            headers={"Authorization": f"Bearer {token}"},
            timeout=5,
        )
        if r.status_code == 200:
            return r.json().get("username")
    except (requests.exceptions.RequestException, ValueError):
        pass
    return None


def valid_filename(name):
    if not isinstance(name, str):
        return False

    if not (1 <= len(name) <= 255):
        return False

    if "/" in name or "\\" in name or "\x00" in name:
        return False

    # [from AI v1] no control characters (newlines would forge lines in the server log, A10)
    if any(unicodedata.category(c) in ("Cc", "Cs") for c in name):
        return False

    return True


def remove_quietly(path):
    # [from AI v1] used when the DB insert fails after the file was written
    try:
        os.remove(path)
    except OSError:
        pass


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


class Handler(socketserver.StreamRequestHandler):
    def setup(self):
        # [from AI v1] every recv/send on this connection times out after IDLE_TIMEOUT
        self.request.settimeout(IDLE_TIMEOUT)
        super().setup()

    def send_json(self, obj):
        self.wfile.write((json.dumps(obj) + "\n").encode("utf-8"))

    def reject(self, reason):
        self.send_json({"ok": False, "error": reason})

    def handle(self):
        print("connected:", self.client_address)
        try:
            self.serve_requests()
        except socket.timeout:
            # [from AI v1] idle client: just hang up
            print("idle timeout:", self.client_address)
        except OSError as e:
            print("connection error:", self.client_address, e)
        print("disconnected:", self.client_address)

    def serve_requests(self):
        while True:
            # [from AI v1] A1: read at most MAX_HEADER + 1 bytes, so one client cannot
            # fill the RAM with a line that never ends
            line = self.rfile.readline(MAX_HEADER + 1)
            if not line:
                break
            if len(line) > MAX_HEADER:
                # we stopped in the middle of the line, the stream is out of sync: close
                self.reject("header too long")
                break

            try:
                # [from AI v1] A7: decode explicitly so bad UTF-8 gets an answer, not a crash
                header = json.loads(line.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                self.reject("bad json")
                continue

            if not isinstance(header, dict):
                self.reject("bad json")
                continue

            msg_type = header.get("type")
            if msg_type not in ("UPLOAD", "DOWNLOAD", "LIST"):
                self.reject("unknown type")
                continue

            if msg_type == "UPLOAD":
                # [from AI v1] check the size before the token, so a huge size is refused
                # without calling /whoami (bool is an int in Python, so reject it too)
                size = header.get("size")
                if not isinstance(size, int) or isinstance(size, bool) or size < 0:
                    self.reject("bad size")
                    break
                if size > MAX_SIZE:
                    self.reject("file too large")
                    break

            owner = verify_token(header.get("token"))
            if owner is None:
                self.reject("invalid token")
                break

            if msg_type == "UPLOAD":
                filename = header.get("filename")
                if not valid_filename(filename):
                    self.reject("bad filename")
                    break

                data = self.rfile.read(size)
                if len(data) != size:
                    break

                path = os.path.join(STORAGE_DIR, uuid.uuid4().hex)

                try:
                    # "xb" = create only, fails if the file exists (extra guard for W15)
                    with open(path, "xb") as w:
                        w.write(data)
                except OSError:
                    self.reject("write failed")
                    continue

                file_id = save_file_record(owner, filename, size, path)
                if file_id is None:
                    remove_quietly(path)  # [from AI v1] no orphan file without a DB row
                    self.reject("db error")
                else:
                    print("upload:", owner, repr(filename), size, "bytes ->", path)
                    self.send_json({"ok": True, "id": file_id})

            elif msg_type == "LIST":
                files = list_files(owner)  # W11: owner passed in
                if files is None:
                    self.reject("db error")
                else:
                    self.send_json({"ok": True, "files": files})

            elif msg_type == "DOWNLOAD":
                filename = header.get("filename")
                if not isinstance(filename, str) or not filename:
                    self.reject("bad filename")
                    continue

                path = find_file(owner, filename)
                if path is None:
                    self.reject("not found")
                    continue

                try:
                    with open(path, "rb") as r:
                        data = r.read()
                except OSError:
                    self.reject("not found")
                    continue
                self.send_json({"ok": True, "size": len(data)})
                self.wfile.write(data)


if __name__ == "__main__":
    # [from AI v1] storage folder readable by the service user only
    os.makedirs(STORAGE_DIR, mode=0o700, exist_ok=True)
    with Server((HOST, PORT), Handler) as server:
        print(f"file service (hybrid) listening on {HOST}:{PORT}")
        server.serve_forever()
