# Throwaway before/after test for the file service: v0 (port 9000) vs v1 (port 9001).
# Not part of the graded code. Stdlib only, run from the laptop.
# Usage: python test_files_v1.py [file_host] [api_host]
#   v0 uses API :8080, v1 uses API :8081 (v1 tokens only work on the v1 API).
import json, socket, sys, time
import urllib.error, urllib.request

FILE_HOST = sys.argv[1] if len(sys.argv) > 1 else "192.168.56.12"
API_HOST = sys.argv[2] if len(sys.argv) > 2 else "192.168.56.11"
TARGETS = [("v0", 9000, f"http://{API_HOST}:8080"), ("v1", 9001, f"http://{API_HOST}:8081"),
           ("aiv1", 9002, f"http://{API_HOST}:8082"), ("hybrid", 9003, f"http://{API_HOST}:8081")]
PASSWORD = "wonderland"
TAG = str(int(time.time()))  # fresh file names on every run


def api_post(api, path, body):
    req = urllib.request.Request(f"{api}{path}", data=json.dumps(body).encode("utf-8"),
                                 headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return json.loads(r.read())
    except urllib.error.HTTPError as e:
        return json.loads(e.read() or b"{}")


def token_for(api, user):
    api_post(api, "/register", {"username": user, "password": PASSWORD})  # 409 is fine
    reply = api_post(api, "/login", {"username": user, "password": PASSWORD})
    if "token" not in reply:
        raise SystemExit(f"login {user} on {api} failed: {reply}")
    return reply["token"]


def request(port, header, payload=b"", timeout=5):
    """One request per connection. Returns (reply_dict, body_bytes or None)."""
    with socket.create_connection((FILE_HOST, port), timeout=timeout) as s:
        f = s.makefile("rb")
        s.sendall((json.dumps(header) + "\n").encode("utf-8") + payload)
        line = f.readline()
        if not line:
            return {"closed": True}, None
        reply = json.loads(line)
        data = None
        if header["type"] == "DOWNLOAD" and reply.get("ok"):
            data = f.read(reply["size"])
        return reply, data


def upload(port, tok, name, data):
    return request(port, {"type": "UPLOAD", "token": tok, "filename": name, "size": len(data)}, data)[0]


def download(port, tok, name):
    return request(port, {"type": "DOWNLOAD", "token": tok, "filename": name})


for label, port, api in TARGETS:
    print(f"\n===== {label}: file :{port}, API {api} =====")
    try:
        socket.create_connection((FILE_HOST, port), timeout=3).close()
        t2, t3 = token_for(api, "demo2"), token_for(api, "demo3")
    except (OSError, SystemExit) as e:
        print("  skipped (is the file service / API running?):", e)
        continue

    shared = f"shared_{TAG}.txt"
    only2 = f"only2_{TAG}.txt"

    # Setup: demo2 uploads two files, then demo3 uploads a file with the same name as one of them.
    print("demo2 UPLOAD", only2, "->", upload(port, t2, only2, b"demo2 private data"))
    print("demo2 UPLOAD", shared, "->", upload(port, t2, shared, b"demo2 original"))
    print("demo3 UPLOAD", shared, "->", upload(port, t3, shared, b"demo3 OVERWROTE THIS"))

    # W15: does demo2 still get its own content back?
    reply, data = download(port, t2, shared)
    print(f"[W15] demo2 DOWNLOAD {shared} ->", reply, data)
    print("      expected v0: demo3's bytes (overwritten) | v1: b'demo2 original'")

    # W11: can demo3 see / read demo2's private file?
    reply, _ = request(port, {"type": "LIST", "token": t3})
    names = [(x["filename"], x["owner"]) for x in reply.get("files", [])] if reply.get("ok") else reply
    others = [n for n in names if isinstance(n, tuple) and n[1] != "demo3"] if isinstance(names, list) else names
    print("[W11] demo3 LIST, rows owned by someone else:", len(others) if isinstance(others, list) else others)
    print("      expected v0: > 0 | v1: 0")
    reply, data = download(port, t3, only2)
    print(f"[W11] demo3 DOWNLOAD {only2} ->", reply, data)
    print("      expected v0: ok + demo2's bytes | v1: error, no data")

    # W10: path traversal on download.
    reply, data = download(port, t2, "../../../etc/passwd")
    print("[W10] demo2 DOWNLOAD ../../../etc/passwd ->", reply, (data or b"").split(b"\n")[0] or None)
    print("      expected v0: ok + 'root:x:0:0...' | v1: error")

    # W10 (write side), v1 only. Target is /tmp so an unfixed server only drops a harmless file there.
    if label != "v0":
        print("[W10] demo2 UPLOAD ../../../tmp/evil_test.txt ->", upload(port, t2, "../../../tmp/evil_test.txt", b"x"))
        print("      expected v1: rejected, or stored under a random name inside ~/storage_v1")
        print("      check on vm2: ls -l /tmp/evil_test.txt  (must NOT exist)")

    # W12: announce a 10 GB upload, send nothing. v1 should refuse at once; v0 just waits.
    try:
        reply, _ = request(port, {"type": "UPLOAD", "token": t2, "filename": "big.bin", "size": 10 * 1024**3}, timeout=3)
        print("[W12] UPLOAD size=10GB ->", reply)
    except socket.timeout:
        print("[W12] UPLOAD size=10GB -> no reply in 3 s (server is waiting to receive 10 GB)")
    print("      expected v0: connection dropped without a reply (handler tries to allocate 10 GB ->")
    print("      MemoryError in the server log) | v1: {'ok': False, 'error': ...} before reading the body")

    # A1 / A7 (AI audit findings), v1 targets only: a 64 KiB header line with no newline,
    # and a header line with invalid UTF-8. A fixed server answers with an error.
    if label != "v0":
        for tag, payload in (("A1 64 KiB line, no newline", b"A" * 65536),
                             ("A7 invalid UTF-8 header", b'{"type":"LIST","token":"\xff\xfe"}\n')):
            try:
                with socket.create_connection((FILE_HOST, port), timeout=3) as s:
                    s.sendall(payload)
                    if tag.startswith("A1"):
                        s.shutdown(socket.SHUT_WR)
                    got = s.recv(200)
                print(f"[{tag}] ->", got or "connection closed, no reply")
            except (socket.timeout, OSError) as e:
                print(f"[{tag}] ->", type(e).__name__, e)

