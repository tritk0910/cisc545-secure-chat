import json
import os
import socketserver
import uuid

import psycopg
import requests

STORAGE_DIR = os.path.expanduser("~/storage_v1")
DB_DSN = "host=127.0.0.1 dbname=filedb user=filesvc password=filepass connect_timeout=3"

HOST = "0.0.0.0"
PORT = 9001
API_URL = "http://192.168.56.11:8081"

MAX_SIZE = 10 * 1024 * 1024  # 10 MB, W12


def list_files(owner):
    try:
        with psycopg.connect(DB_DSN, autocommit=True) as conn:
            rows = conn.execute(
                "SELECT filename, size, owner FROM files_v1 WHERE owner = %s ORDER BY id",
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
              "SELECT stored_path FROM files_v1 WHERE owner = %s AND filename = %s "
              "ORDER BY id DESC LIMIT 1",
              (owner, filename)
          ).fetchone()
          if row is None:
              return None
          else:
              return row[0]
    except psycopg.Error as e:
        print("db error:", e)
        return None


def save_file_record(owner, filename, size, path):
    try:
        with psycopg.connect(DB_DSN, autocommit=True) as conn:
            row = conn.execute(
                "INSERT INTO files_v1 (owner, filename, size, stored_path) "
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

    return True


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


class Handler(socketserver.StreamRequestHandler):
    def send_json(self, obj):
        self.wfile.write((json.dumps(obj) + "\n").encode("utf-8"))

    def reject(self, reason):
        self.send_json({"ok": False, "error": reason})

    def handle(self):
        print("connected:", self.client_address)
        while True:
            line = self.rfile.readline()
            if not line:
                break

            try:
                header = json.loads(line)
            except json.JSONDecodeError:
                self.reject("bad json")
                continue

            if not isinstance(header, dict):
                self.reject("bad json")
                continue

            msg_type = header.get("type")
            if msg_type not in ("UPLOAD", "DOWNLOAD", "LIST"):
                self.reject("unknown type")
                continue

            owner = verify_token(header.get("token"))
            if owner is None:
                self.reject("invalid token")
                break

            if msg_type == "UPLOAD":
                filename = header.get("filename")

                if not valid_filename(filename):
                    self.reject("bad filename")
                    break

                size = header.get("size")
                if not isinstance(size, int) or size < 0:
                    self.reject("bad size")
                    break
                
                if size > MAX_SIZE:
                    self.reject("file too large")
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
                    self.reject("db error")
                else:
                    print("upload:", owner, filename, size, "bytes ->", path)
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
        print("disconnected:", self.client_address)


if __name__ == "__main__":
    os.makedirs(STORAGE_DIR, exist_ok=True)
    with Server((HOST, PORT), Handler) as server:
        print(f"file service listening on {HOST}:{PORT}")
        server.serve_forever()