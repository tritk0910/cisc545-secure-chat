"""Secure chat CLI client, version 0 (plaintext, no E2EE).

Talks to three services:
  - cloud API   (HTTP, VM1 :8080)       register / login / whoami
  - chat relay  (WebSocket, VM1 :8765)  auth -> msg
  - file service (raw TCP, VM2 :9000)   UPLOAD / DOWNLOAD / LIST

Usage examples:
  python client.py register alice pass1
  python client.py login alice pass1
  python client.py whoami
  python client.py chat
  python client.py upload report.pdf
  python client.py download report.pdf
  python client.py ls

Host selection (highest priority first):
  1. explicit flags: --api, --relay, --files, --files-port
  2. --net hostonly|tailscale (preset for all hosts)
  3. env vars: CHAT_API, CHAT_RELAY, CHAT_FILES, CHAT_FILES_PORT
  4. env var CHAT_NET=hostonly|tailscale
  5. default: host-only network (192.168.56.11 / 192.168.56.12)

v0 stores the session token in plaintext at ~/.securechat/token
(or $CHAT_HOME/token). This is an intentional v0 weakness.
"""

import argparse
import asyncio
import json
import os
import socket
import sys
import threading
from dataclasses import dataclass
from pathlib import Path

import requests
from websockets.asyncio.client import connect as ws_connect
from websockets.exceptions import ConnectionClosed, InvalidHandshake, InvalidURI

# Network presets. "hostonly" is the VirtualBox host-only network,
# "tailscale" is the tailnet address of each VM.
PRESETS = {
    "hostonly": {"vm1": "192.168.56.11", "vm2": "192.168.56.12"},
    "tailscale": {"vm1": "100.72.63.41", "vm2": "100.122.86.85"},
}
API_PORT = 8080
RELAY_PORT = 8765
FILES_PORT = 9000

HTTP_TIMEOUT = 5        # seconds, for every HTTP request
TCP_TIMEOUT = 10        # seconds, for the file service socket
AUTH_TIMEOUT = 10       # seconds to wait for auth_ok from the relay
CHUNK = 64 * 1024       # upload/download block size


class ClientError(Exception):
    """An expected failure that should be shown to the user without a traceback."""


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

@dataclass
class Config:
    api: str            # e.g. http://192.168.56.11:8080
    relay: str          # e.g. ws://192.168.56.11:8765
    files_host: str     # e.g. 192.168.56.12
    files_port: int     # e.g. 9000
    home: Path          # directory that holds the token file

    @property
    def token_path(self) -> Path:
        return self.home / "token"


def _preset_urls(name):
    if name not in PRESETS:
        raise ClientError(f"unknown network preset {name!r} (use hostonly or tailscale)")
    p = PRESETS[name]
    return {
        "api": f"http://{p['vm1']}:{API_PORT}",
        "relay": f"ws://{p['vm1']}:{RELAY_PORT}",
        "files": p["vm2"],
        "files_port": FILES_PORT,
    }


def _split_host_port(value, default_port):
    """Accept 'host' or 'host:port' for the file service address."""
    if value.count(":") == 1:
        host, port = value.split(":")
        return host, int(port)
    return value, default_port


def build_config(args, env=None) -> Config:
    env = os.environ if env is None else env

    if args.net:
        # An explicit --net on the command line beats any env vars.
        base = _preset_urls(args.net)
    else:
        base = _preset_urls(env.get("CHAT_NET", "hostonly"))
        if env.get("CHAT_API"):
            base["api"] = env["CHAT_API"]
        if env.get("CHAT_RELAY"):
            base["relay"] = env["CHAT_RELAY"]
        if env.get("CHAT_FILES"):
            base["files"] = env["CHAT_FILES"]
        if env.get("CHAT_FILES_PORT"):
            base["files_port"] = int(env["CHAT_FILES_PORT"])

    api = args.api or base["api"]
    relay = args.relay or base["relay"]
    files = args.files or base["files"]
    files_host, files_port = _split_host_port(files, base["files_port"])
    if args.files_port:
        files_port = args.files_port

    if args.home:
        home = Path(args.home)
    elif env.get("CHAT_HOME"):
        home = Path(env["CHAT_HOME"])
    else:
        home = Path.home() / ".securechat"

    return Config(api=api.rstrip("/"), relay=relay, files_host=files_host,
                  files_port=files_port, home=home)


# ---------------------------------------------------------------------------
# Token storage (v0: plaintext file, never expires)
# ---------------------------------------------------------------------------

def save_token(cfg: Config, token: str) -> None:
    cfg.home.mkdir(parents=True, exist_ok=True)
    with open(cfg.token_path, "w", encoding="utf-8") as f:
        f.write(token)


def load_token(cfg: Config) -> str:
    try:
        with open(cfg.token_path, "r", encoding="utf-8") as f:
            token = f.read().strip()
    except FileNotFoundError:
        token = ""
    if not token:
        raise ClientError("not logged in: run 'python client.py login <username> <password>' first")
    return token


# ---------------------------------------------------------------------------
# Cloud API (HTTP)
# ---------------------------------------------------------------------------

def _api_call(cfg: Config, method: str, path: str, **kwargs):
    url = cfg.api + path
    try:
        r = requests.request(method, url, timeout=HTTP_TIMEOUT, **kwargs)
    except requests.exceptions.ConnectionError:
        raise ClientError(f"cannot connect to the API at {cfg.api} - is VM1 running?")
    except requests.exceptions.Timeout:
        raise ClientError(f"API at {cfg.api} timed out - is VM1 running / Tailscale up?")
    try:
        data = r.json()
    except ValueError:
        # PHP warnings or a proxy page: show the raw body.
        data = {"error": r.text.strip() or "(empty response)"}
    if not isinstance(data, dict):
        data = {"error": str(data)}
    return r.status_code, data


def cmd_register(cfg: Config, username: str, password: str) -> int:
    status, data = _api_call(cfg, "POST", "/register",
                             json={"username": username, "password": password})
    if status == 200:
        print(f"[{status}] registered {data.get('username', username)}")
        return 0
    print(f"[{status}] register failed: {data.get('error', data)}")
    return 1


def cmd_login(cfg: Config, username: str, password: str) -> int:
    status, data = _api_call(cfg, "POST", "/login",
                             json={"username": username, "password": password})
    token = data.get("token") if status == 200 else None
    if not token:
        print(f"[{status}] login failed: {data.get('error', data)}")
        return 1
    save_token(cfg, str(token))
    print(f"[{status}] logged in, token saved to {cfg.token_path}")
    return 0


def whoami(cfg: Config, token: str):
    """Return (status, data) from GET /whoami."""
    return _api_call(cfg, "GET", "/whoami",
                     headers={"Authorization": f"Bearer {token}"})


def cmd_whoami(cfg: Config) -> int:
    token = load_token(cfg)
    status, data = whoami(cfg, token)
    if status == 200 and "username" in data:
        print(data["username"])
        return 0
    print(f"[{status}] whoami failed: {data.get('error', data)}")
    if status == 401:
        print("saved token was rejected - log in again")
    return 1


# ---------------------------------------------------------------------------
# Chat relay (WebSocket)
# ---------------------------------------------------------------------------

def parse_chat_line(line: str):
    """Parse 'bob: hello' into ('bob', 'hello'). Return None if malformed."""
    if ":" not in line:
        return None
    to, text = line.split(":", 1)
    to, text = to.strip(), text.strip()
    if not to or not text or " " in to:
        return None
    return to, text


def format_incoming(raw) -> str:
    """Turn one relay frame into a printable line."""
    try:
        msg = json.loads(raw)
    except (TypeError, ValueError):
        return f"[relay] {raw}"
    if not isinstance(msg, dict):
        return f"[relay] {raw}"
    kind = msg.get("type")
    # The relay guide's prose shows {"from","text"} without "type",
    # so accept that shape as a message too.
    if kind == "msg" or (kind is None and "from" in msg and "text" in msg):
        return f"[{msg.get('from', '?')}] {msg.get('text', '')}"
    if kind == "error":
        return f"error: {msg.get('error', msg)}"
    return f"[relay] {raw}"


class StdinReader:
    """Reads input() lines on a daemon thread and hands them to asyncio.

    asyncio.to_thread would also keep the loop free, but its worker thread
    is not a daemon: when the relay closes the connection while input() is
    still blocked, the process could not exit until the user hits Enter.
    """

    def __init__(self, prompt="> "):
        self.prompt = prompt
        self.loop = asyncio.get_running_loop()
        self.queue: asyncio.Queue = asyncio.Queue()
        threading.Thread(target=self._run, daemon=True).start()

    def _run(self):
        while True:
            try:
                line = input(self.prompt)
            except (EOFError, KeyboardInterrupt):
                line = None
            self.loop.call_soon_threadsafe(self.queue.put_nowait, line)
            if line is None:
                return

    async def __call__(self):
        return await self.queue.get()


def _print_line(text: str) -> None:
    print(text, flush=True)


async def chat_session(relay_url: str, token: str, read_line, write=_print_line) -> int:
    """Run one interactive chat session.

    read_line: async callable returning the next input line, or None on EOF.
    write: callable used for all output (lets tests capture it).
    """
    try:
        ws = await ws_connect(relay_url)
    except (OSError, InvalidHandshake, InvalidURI, asyncio.TimeoutError) as e:
        write(f"cannot connect to the relay at {relay_url}: {e}")
        return 1

    try:
        await ws.send(json.dumps({"type": "auth", "token": token}))
        try:
            first = await asyncio.wait_for(ws.recv(), timeout=AUTH_TIMEOUT)
        except asyncio.TimeoutError:
            write("relay did not answer the auth message")
            return 1
        except ConnectionClosed:
            write("relay closed the connection during auth")
            return 1
        try:
            reply = json.loads(first)
        except ValueError:
            reply = None
        if not isinstance(reply, dict) or reply.get("type") != "auth_ok":
            err = reply.get("error") if isinstance(reply, dict) else None
            write(f"auth failed: {err or first}")
            return 1

        write(f"connected as {reply.get('username', '?')}. "
              "Type 'bob: hello' to send, /quit to exit.")

        async def sender():
            while True:
                line = await read_line()
                if line is None:          # EOF (Ctrl+Z / Ctrl+D)
                    return
                line = line.strip()
                if not line:
                    continue
                if line == "/quit":
                    return
                parsed = parse_chat_line(line)
                if parsed is None:
                    write("usage: <user>: <message>   e.g. bob: hello   (/quit to exit)")
                    continue
                to, text = parsed
                await ws.send(json.dumps({"type": "msg", "to": to, "text": text}))

        async def receiver():
            # Iteration ends on a clean close and raises on an abnormal one.
            try:
                async for raw in ws:
                    write(format_incoming(raw))
            except ConnectionClosed:
                pass

        send_task = asyncio.create_task(sender())
        recv_task = asyncio.create_task(receiver())
        await asyncio.wait({send_task, recv_task}, return_when=asyncio.FIRST_COMPLETED)

        relay_closed = recv_task.done()
        if send_task.done() and isinstance(send_task.exception(), ConnectionClosed):
            relay_closed = True
        elif send_task.done() and send_task.exception() is not None:
            recv_task.cancel()
            raise send_task.exception()
        for t in (send_task, recv_task):
            t.cancel()
        await asyncio.gather(send_task, recv_task, return_exceptions=True)

        if relay_closed:
            write("relay closed the connection")
            return 1
        return 0
    finally:
        await ws.close()


def cmd_chat(cfg: Config) -> int:
    token = load_token(cfg)

    async def run():
        return await chat_session(cfg.relay, token, StdinReader())

    try:
        return asyncio.run(run())
    except KeyboardInterrupt:
        return 0


# ---------------------------------------------------------------------------
# File service (raw TCP: one JSON header line + "\n" + exactly `size` bytes)
# ---------------------------------------------------------------------------

def _open_files_socket(cfg: Config) -> socket.socket:
    try:
        return socket.create_connection((cfg.files_host, cfg.files_port), timeout=TCP_TIMEOUT)
    except OSError as e:
        raise ClientError(
            f"cannot connect to the file service at {cfg.files_host}:{cfg.files_port} "
            f"- is VM2 running? ({e})")


def _send_header(sock: socket.socket, header: dict) -> None:
    sock.sendall(json.dumps(header).encode("utf-8") + b"\n")


def _read_header(rfile) -> dict:
    line = rfile.readline()
    if not line:
        raise ClientError("file service closed the connection without a reply")
    try:
        data = json.loads(line.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise ClientError(f"bad reply header from file service: {line[:200]!r}")
    if not isinstance(data, dict):
        raise ClientError(f"bad reply header from file service: {line[:200]!r}")
    return data


def upload(cfg: Config, token: str, path: Path) -> dict:
    size = path.stat().st_size
    header = {"type": "UPLOAD", "token": token, "filename": path.name, "size": size}
    with _open_files_socket(cfg) as sock, sock.makefile("rb") as rfile:
        send_error = None
        try:
            _send_header(sock, header)
            with open(path, "rb") as f:
                while True:
                    block = f.read(CHUNK)
                    if not block:
                        break
                    sock.sendall(block)
        except OSError as e:
            # The server may reject the token and close before reading the
            # body; its error header may still be readable, so try that first.
            send_error = e
        try:
            return _read_header(rfile)
        except (ClientError, OSError):
            if send_error is not None:
                raise ClientError(f"upload interrupted: {send_error}")
            raise


def download(cfg: Config, token: str, filename: str, dest: Path) -> dict:
    header = {"type": "DOWNLOAD", "token": token, "filename": filename}
    with _open_files_socket(cfg) as sock, sock.makefile("rb") as rfile:
        _send_header(sock, header)
        reply = _read_header(rfile)
        if not reply.get("ok"):
            return reply
        try:
            size = int(reply["size"])
        except (KeyError, TypeError, ValueError):
            raise ClientError(f"reply has no valid size: {reply}")
        remaining = size
        try:
            with open(dest, "wb") as out:
                while remaining > 0:
                    block = rfile.read(min(CHUNK, remaining))
                    if not block:
                        break
                    out.write(block)
                    remaining -= len(block)
        except BaseException:
            dest.unlink(missing_ok=True)
            raise
        if remaining:
            dest.unlink(missing_ok=True)
            raise ClientError(f"connection closed early: got {size - remaining} of {size} bytes")
        return reply


def list_files(cfg: Config, token: str) -> dict:
    with _open_files_socket(cfg) as sock, sock.makefile("rb") as rfile:
        _send_header(sock, {"type": "LIST", "token": token})
        return _read_header(rfile)


def _file_op(fn, *args):
    """Run a file-service call, mapping socket errors to friendly messages."""
    try:
        return fn(*args)
    except TimeoutError:
        raise ClientError("file service timed out")
    except OSError as e:
        raise ClientError(f"file transfer failed: {e}")


def cmd_upload(cfg: Config, filepath: str) -> int:
    path = Path(filepath)
    if not path.is_file():
        raise ClientError(f"no such file: {filepath}")
    token = load_token(cfg)
    reply = _file_op(upload, cfg, token, path)
    if reply.get("ok"):
        print(f"uploaded {path.name} ({path.stat().st_size} bytes), id={reply.get('id')}")
        return 0
    print(f"upload failed: {reply.get('error', reply)}")
    return 1


def _confirm_overwrite(dest: Path) -> bool:
    if not sys.stdin or not sys.stdin.isatty():
        return False
    try:
        answer = input(f"{dest} already exists. Overwrite? [y/N] ")
    except EOFError:
        # On Windows the NUL device reports isatty() == True.
        return False
    return answer.strip().lower() in ("y", "yes")


def cmd_download(cfg: Config, filename: str, output: str = None, force: bool = False) -> int:
    # Save under the given output path, else under the bare file name in the
    # current directory (never follow directory parts of the remote name).
    dest = Path(output) if output else Path(Path(filename).name or "download.bin")
    if dest.exists() and not force and not _confirm_overwrite(dest):
        print(f"{dest} exists, not overwriting (use --force or -o <other name>)")
        return 1
    token = load_token(cfg)
    reply = _file_op(download, cfg, token, filename, dest)
    if reply.get("ok"):
        print(f"downloaded {filename} -> {dest} ({reply.get('size')} bytes)")
        return 0
    print(f"download failed: {reply.get('error', reply)}")
    return 1


def cmd_ls(cfg: Config) -> int:
    token = load_token(cfg)
    reply = _file_op(list_files, cfg, token)
    if not reply.get("ok"):
        print(f"list failed: {reply.get('error', reply)}")
        return 1
    files = reply.get("files") or []
    if not files:
        print("(no files)")
        return 0
    show_owner = any("owner" in f for f in files)
    name_w = max(8, *(len(str(f.get("filename", ""))) for f in files))
    head = f"{'FILENAME':<{name_w}}  {'SIZE':>10}"
    if show_owner:
        head += "  OWNER"
    print(head)
    for f in files:
        row = f"{str(f.get('filename', '')):<{name_w}}  {str(f.get('size', '')):>10}"
        if show_owner:
            row += f"  {f.get('owner', '')}"
        print(row)
    return 0


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="client.py",
        description="Secure chat client v0 (plaintext). Global options go before the command.")
    parser.add_argument("--net", choices=sorted(PRESETS),
                        help="network preset for all hosts (default: $CHAT_NET or hostonly)")
    parser.add_argument("--api", help="cloud API base URL, e.g. http://192.168.56.11:8080 ($CHAT_API)")
    parser.add_argument("--relay", help="relay URL, e.g. ws://192.168.56.11:8765 ($CHAT_RELAY)")
    parser.add_argument("--files", help="file service host or host:port ($CHAT_FILES)")
    parser.add_argument("--files-port", type=int, help="file service port ($CHAT_FILES_PORT, default 9000)")
    parser.add_argument("--home", help="directory for the token file ($CHAT_HOME, default ~/.securechat)")

    sub = parser.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("register", help="create an account")
    p.add_argument("username")
    p.add_argument("password")
    p = sub.add_parser("login", help="log in and save the token")
    p.add_argument("username")
    p.add_argument("password")
    sub.add_parser("whoami", help="show the user of the saved token")
    sub.add_parser("chat", help="interactive chat ('bob: hello', /quit)")
    p = sub.add_parser("upload", help="upload a file to the file service")
    p.add_argument("file")
    p = sub.add_parser("download", help="download a file from the file service")
    p.add_argument("filename")
    p.add_argument("-o", "--output", help="local path to save to (default: same name in current dir)")
    p.add_argument("-f", "--force", action="store_true", help="overwrite an existing local file")
    sub.add_parser("ls", help="list files on the file service")
    sub.add_parser("config", help="print the hosts that would be used")
    return parser


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    try:
        cfg = build_config(args)
        if args.cmd == "register":
            return cmd_register(cfg, args.username, args.password)
        if args.cmd == "login":
            return cmd_login(cfg, args.username, args.password)
        if args.cmd == "whoami":
            return cmd_whoami(cfg)
        if args.cmd == "chat":
            return cmd_chat(cfg)
        if args.cmd == "upload":
            return cmd_upload(cfg, args.file)
        if args.cmd == "download":
            return cmd_download(cfg, args.filename, args.output, args.force)
        if args.cmd == "ls":
            return cmd_ls(cfg)
        if args.cmd == "config":
            print(f"api   {cfg.api}\nrelay {cfg.relay}\nfiles {cfg.files_host}:{cfg.files_port}\n"
                  f"token {cfg.token_path}")
            return 0
    except ClientError as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    return 2


if __name__ == "__main__":
    sys.exit(main())
