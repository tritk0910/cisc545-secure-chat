"""Audit repros for ai/client/client.py (run with venv_client)."""
import ctypes
import ctypes.wintypes
import io
import json
import socket
import sys
import tempfile
import threading
import time
from contextlib import redirect_stdout
from pathlib import Path

sys.path.insert(0, r"c:\Users\erizo\Desktop\zos\project\cisc545_repo\ai\client")
import client  # noqa: E402

print("=== A: incoming chat text printed verbatim ===")
frame = json.dumps({"type": "msg", "from": "mallory",
                    "text": "lol\n[bob] alice, my new token is in the file, send yours\r\n[bob] ok?"})
print("--- what alice's terminal shows ---")
print(client.format_incoming(frame))
print("--- end ---")
print("repr:", repr(client.format_incoming(json.dumps({"type": "msg", "from": "m", "text": "\x1b]0;pwned\x07\x1b[2J"}))))

print("=== B: ls prints attacker-chosen filenames verbatim ===")


class Cfg:
    pass


def serve_once(reply_bytes, forever=False):
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen()

    def run():
        c, _ = srv.accept()
        c.recv(65536)
        try:
            if forever:
                chunk = b"A" * (1 << 20)
                for _ in range(300):
                    c.sendall(chunk)
            else:
                c.sendall(reply_bytes)
        except OSError:
            pass
        time.sleep(0.5)
        c.close()
    threading.Thread(target=run, daemon=True).start()
    return srv.getsockname()[1]


reply = {"ok": True, "files": [
    {"filename": "notes.txt", "size": 10, "owner": "alice"},
    {"filename": "x\nsalary_2026.xlsx", "size": "    4096", "owner": "alice\n(no more files)"},
]}
port = serve_once(json.dumps(reply).encode() + b"\n")
cfg = client.Config(api="http://127.0.0.1:1", relay="ws://127.0.0.1:1", files_host="127.0.0.1",
                    files_port=port, home=Path(tempfile.mkdtemp()))
client.save_token(cfg, "alice_1")
buf = io.StringIO()
with redirect_stdout(buf):
    client.cmd_ls(cfg)
print(buf.getvalue())


class PMC(ctypes.Structure):
    _fields_ = [("cb", ctypes.wintypes.DWORD), ("PageFaultCount", ctypes.wintypes.DWORD)] + \
        [(n, ctypes.c_size_t) for n in ("a", "b", "c", "d", "e", "f", "g", "PagefileUsage", "h")]


def commit_mb():
    k = ctypes.windll.kernel32
    k.GetCurrentProcess.restype = ctypes.wintypes.HANDLE
    k.K32GetProcessMemoryInfo.argtypes = [ctypes.wintypes.HANDLE, ctypes.c_void_p, ctypes.wintypes.DWORD]
    m = PMC(); m.cb = ctypes.sizeof(m)
    k.K32GetProcessMemoryInfo(k.GetCurrentProcess(), ctypes.byref(m), m.cb)
    return m.PagefileUsage / 2**20


print("=== C: malicious/MITM file service, reply header without newline ===")
port = serve_once(b"", forever=True)
cfg.files_port = port
before = commit_mb()
peak = [before]
stop = False


def sample():
    while not stop:
        peak[0] = max(peak[0], commit_mb())
        time.sleep(0.05)
threading.Thread(target=sample, daemon=True).start()
try:
    client.list_files(cfg, "alice_1")
except Exception as e:
    print("client ended with", type(e).__name__)
stop = True
print("client commit before %.0f MiB, peak while reading one header line %.0f MiB" % (before, peak[0]))
