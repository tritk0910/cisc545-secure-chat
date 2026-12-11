# Tiny raw-TCP client for demoing the file service by hand. Stdlib only.
#   py tcp_client.py 9000            v0 (host-only IP)
#   py tcp_client.py 9001            my v1
#   py tcp_client.py 9003 100.122.86.85   hybrid over Tailscale
# Paste one JSON header per line. For UPLOAD, the next line you type is the file content;
# it must be exactly `size` bytes (the client checks before sending). Ctrl+C to quit.
import json, socket, sys

PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 9000
HOST = sys.argv[2] if len(sys.argv) > 2 else "192.168.56.12"


def connect():
    s = socket.create_connection((HOST, PORT), timeout=10)
    return s, s.makefile("rb")


def main():
    s, f = connect()
    print(f"connected to {HOST}:{PORT}. Paste a JSON header:")
    while True:
        try:
            line = input("> ").strip()
        except (EOFError, KeyboardInterrupt):
            break
        if not line:
            continue
        try:
            header = json.loads(line)
        except ValueError:
            header = None  # send it anyway: shows how the server handles bad JSON
        body = b""
        if isinstance(header, dict) and header.get("type") == "UPLOAD":
            body = input("content> ").encode("utf-8")
            if isinstance(header.get("size"), int) and len(body) != header["size"] and header["size"] <= 1024:
                print(f"  content is {len(body)} bytes but size says {header['size']}; fix one of them")
                continue
        packet = line.encode("utf-8") + b"\n" + body
        reply = b""
        for attempt in (1, 2):
            try:
                s.sendall(packet)
                reply = f.readline()
            except OSError as e:
                reply = b""
                print("  error:", e)
            if reply:
                break
            # No reply: the server closed this connection. Either it was idle too long
            # (the hybrid closes after 30 s) or the server rejected the request and hung up.
            s.close()
            s, f = connect()
            if attempt == 1:
                print("  connection was closed by the server; reconnected, sending again")
        if not reply:
            print("  server closed the connection without a reply")
            continue
        print("  <", reply.decode("utf-8", "replace").strip())
        try:
            r = json.loads(reply)
        except ValueError:
            continue
        if isinstance(header, dict) and header.get("type") == "DOWNLOAD" and r.get("ok"):
            data = f.read(r["size"]).decode("utf-8", "replace")
            lines = data.split("\n")
            print("  < data:", "\n          ".join(lines[:4]))
            if len(lines) > 4:
                print(f"          ... ({len(data)} bytes in total)")
    s.close()


if __name__ == "__main__":
    main()
