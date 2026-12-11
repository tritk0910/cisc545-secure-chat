# Throwaway test for step 3 (token auth): not part of the graded code.
# Usage: python test_auth.py [file_host] [api_url]
import json, socket, sys
import urllib.request

host = sys.argv[1] if len(sys.argv) > 1 else "192.168.56.12"
api = sys.argv[2] if len(sys.argv) > 2 else "http://192.168.56.11:8080"


def login(username, password):
    req = urllib.request.Request(
        f"{api}/login",
        data=json.dumps({"username": username, "password": password}).encode("utf-8"),
        headers={"Content-Type": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=5) as r:
        return json.loads(r.read())["token"]


def ask(header, body=b""):
    """Open a new connection, send one request, return (reply, connection_closed_after)."""
    with socket.create_connection((host, 9000), timeout=5) as s:
        f = s.makefile("rb")
        s.sendall((json.dumps(header) + "\n").encode("utf-8") + body)
        reply = f.readline()
        try:
            s.sendall(b'{"type":"NOPE"}\n')  # probe: is the connection still open?
            closed = f.readline() == b""
        except OSError:
            closed = True
        return reply, closed


token = login("demo2", "wonderland")
print("demo2 token:", token[:8] + "...")
body = b"secret data"
cases = [
    ("LIST, no token", {"type": "LIST"}, b""),
    ("LIST, fake token", {"type": "LIST", "token": "fake_123"}, b""),
    ("LIST, real token", {"type": "LIST", "token": token}, b""),
    ("UPLOAD, fake token", {"type": "UPLOAD", "token": "fake_123", "filename": "a.txt", "size": len(body)}, body),
    ("UPLOAD, real token", {"type": "UPLOAD", "token": token, "filename": "a.txt", "size": len(body)}, body),
]
for name, header, b in cases:
    reply, closed = ask(header, b)
    print(f"{name:20} -> {reply!r}  closed_after={closed}")
