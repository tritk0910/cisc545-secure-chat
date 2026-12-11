# Throwaway test for step 2 (framing): not part of the graded code.
import json, socket, sys, time

host = sys.argv[1] if len(sys.argv) > 1 else "192.168.56.12"
body = "hello file service\n second line".encode("utf-8")

with socket.create_connection((host, 9000), timeout=5) as s:
    f = s.makefile("rb")
    header = {"type": "UPLOAD", "filename": "a.txt", "size": len(body)}
    s.sendall((json.dumps(header) + "\n").encode("utf-8"))
    s.sendall(body[:5])          # first part
    time.sleep(1)                # server must wait for the rest
    s.sendall(body[5:])          # second part
    print("reply 1:", f.readline())
    s.sendall(b"hello\n")         # not JSON
    print("reply 2:", f.readline())
    s.sendall(b'{"type":"NOPE"}\n')
    print("reply 3:", f.readline())
