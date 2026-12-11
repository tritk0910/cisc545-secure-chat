# Throwaway test for step 5 (UPLOAD + LIST + DOWNLOAD): not part of the graded code.
# Usage: python test_files.py [file_host] [api_url] [username] [password]
import hashlib, json, os, socket, sys
import urllib.request

host = sys.argv[1] if len(sys.argv) > 1 else "192.168.56.12"
api = sys.argv[2] if len(sys.argv) > 2 else "http://192.168.56.11:8080"
user = sys.argv[3] if len(sys.argv) > 3 else "demo2"
password = sys.argv[4] if len(sys.argv) > 4 else "wonderland"


def login(username, pw):
    req = urllib.request.Request(
        f"{api}/login",
        data=json.dumps({"username": username, "password": pw}).encode("utf-8"),
        headers={"Content-Type": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=5) as r:
        return json.loads(r.read())["token"]


def recv_exact(f, n):
    data = f.read(n)
    if len(data) != n:
        raise ConnectionError(f"expected {n} bytes, got {len(data)}")
    return data


token = login(user, password)
print(f"{user} token: {token[:8]}...")
body = bytes(range(256)) * 40 + os.urandom(1000)  # binary, includes b"\n" and b"\x00"

# One connection for every request: also checks that the stream stays in sync.
with socket.create_connection((host, 9000), timeout=5) as s:
    f = s.makefile("rb")

    def send(header, payload=b""):
        s.sendall((json.dumps(header) + "\n").encode("utf-8") + payload)
        return json.loads(f.readline())

    print("UPLOAD b.bin   ->", send({"type": "UPLOAD", "token": token, "filename": "b.bin", "size": len(body)}, body))
    print("LIST           ->", send({"type": "LIST", "token": token}))

    reply = send({"type": "DOWNLOAD", "token": token, "filename": "b.bin"})
    print("DOWNLOAD b.bin ->", reply)
    if reply.get("ok"):
        got = recv_exact(f, reply["size"])
        same = hashlib.sha256(got).hexdigest() == hashlib.sha256(body).hexdigest()
        print("  sha256 same as uploaded:", same)

    # W11 evidence (v0 on purpose): any user can download a.txt, which demo2 uploaded
    reply = send({"type": "DOWNLOAD", "token": token, "filename": "a.txt"})
    print("DOWNLOAD a.txt ->", reply)
    if reply.get("ok"):
        print("  content:", recv_exact(f, reply["size"]))

    print("DOWNLOAD nope  ->", send({"type": "DOWNLOAD", "token": token, "filename": "does_not_exist.txt"}))

    # W10 evidence (v0 on purpose): path traversal out of ~/storage
    reply = send({"type": "DOWNLOAD", "token": token, "filename": "../../../etc/passwd"})
    print("DOWNLOAD ../../../etc/passwd ->", reply)
    if reply.get("ok"):
        print("  first line:", recv_exact(f, reply["size"]).split(b"\n")[0])
