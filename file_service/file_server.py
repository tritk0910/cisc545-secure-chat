import json
import socketserver
import requests
import os
import psycopg

STORAGE_DIR = os.path.expanduser("~/storage")
DB_DSN = "host=127.0.0.1 dbname=filedb user=filesvc password=filepass connect_timeout=3"

HOST = "0.0.0.0"
PORT = 9000
API_URL = "http://192.168.56.11:8080"

def list_files():
    try:
      with psycopg.connect(DB_DSN, autocommit=True) as conn:
        rows = conn.execute(
            "SELECT filename, size, owner FROM files ORDER BY id"
        ).fetchall()
        result = []
        for filename, size, owner in rows:
          result.append({"filename": filename, "size": size, "owner": owner})
        return result
    except psycopg.Error as e:
      print("db error:", e)
      return None

def save_file_record(owner, filename, size, path):
  try:
    with psycopg.connect(DB_DSN, autocommit=True) as conn:
      row = conn.execute(
          "INSERT INTO files (owner, filename, size, stored_path) "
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

class Server(socketserver.ThreadingTCPServer):
  allow_reuse_address = True
  daemon_threads = True


class Handler(socketserver.StreamRequestHandler):
  def send_json(self, obj):
    # one JSON object per line, as bytes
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

      token = header.get("token")
      owner = verify_token(token)

      if owner is None:
        self.reject("invalid token")
        break

      if msg_type == "UPLOAD":
        filename = header.get("filename")
        if not isinstance(filename, str) or not filename:
            self.reject("bad filename")
            break
        
        size = header.get("size")
        if not isinstance(size, int) or size < 0:
            self.reject("bad size")
            break
        data = self.rfile.read(size)
        if len(data) != size:
            break

        path = os.path.join(STORAGE_DIR, filename)
        try:
          with open(path, "wb") as w:
            w.write(data)
        except OSError:
          self.reject("write failed")
          continue

        file_id = save_file_record(owner, filename, size, path)
        if file_id is None:
          self.reject("db error")
        else:
          print("upload:", owner, filename, size, "bytes")
          self.send_json({"ok": True, "id": file_id})

      elif msg_type == "LIST":
        files = list_files()
        if files is None:
            self.reject("db error")
        else:
            self.send_json({"ok": True, "files": files})
      elif msg_type == "DOWNLOAD":
        filename = header.get("filename")
        if not isinstance(filename, str) or not filename:
            self.reject("bad filename")
            continue

        path = os.path.join(STORAGE_DIR, filename)
        try:
          with open(path, "rb") as w:
            data = w.read()
        except OSError:
          self.reject("not found")
          continue 
        self.send_json({"ok": True, "size": len(data)})
        self.wfile.write(data)
    print("disconnected:", self.client_address)


if __name__ == "__main__":
    with Server((HOST, PORT), Handler) as server:
        print(f"file service listening on {HOST}:{PORT}")
        server.serve_forever()