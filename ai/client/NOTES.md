# AI-generated CLI client v0: notes

AI version of the v0 client for the CISC 545 comparison (AI vs hand-written).
Plaintext everywhere (HTTP, ws://, raw TCP), no E2EE, no extra hardening.

Files:

- `client.py`: the whole client (argparse subcommands)
- `test_client.py`: local tests against stub servers
- `requirements.txt`: `requests`, `websockets`

## Install (Windows, PowerShell)

```powershell
cd ai\client
py -3.14 -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
```

## Choosing hosts

Default is the host-only network: API `http://192.168.56.11:8080`, relay
`ws://192.168.56.11:8765`, files `192.168.56.12:9000`.

Priority, highest first:

1. Per-host flags: `--api URL`, `--relay URL`, `--files HOST[:PORT]`, `--files-port N`
2. `--net hostonly|tailscale` (a CLI preset overrides the `CHAT_*` env vars)
3. Env vars: `CHAT_API`, `CHAT_RELAY`, `CHAT_FILES` (host or host:port), `CHAT_FILES_PORT`
4. Env var `CHAT_NET=hostonly|tailscale`
5. hostonly defaults

Global flags go before the subcommand. `python client.py config` prints the resolved hosts.

```powershell
python client.py --net tailscale whoami        # one command over Tailscale
$env:CHAT_NET = "tailscale"                    # whole PowerShell session over Tailscale
python client.py --api http://100.72.63.41:8080 whoami
```

Token file: `~\.securechat\token`, in plaintext (an intentional v0 weakness, W table).
`--home DIR` or `CHAT_HOME=DIR` changes the directory that holds `token`, which is
how you run two users on one laptop.

## Usage

```powershell
python client.py register alice pass1     # [200] registered alice
python client.py register alice pass1     # [409] register failed: Existed username
python client.py login alice pass1        # [200] logged in, token saved to ...
python client.py whoami                   # alice
```

Chat between two terminals:

```powershell
# terminal 1
$env:CHAT_HOME = "$HOME\.securechat_alice"
python client.py login alice pass1
python client.py chat
> bob: hi

# terminal 2
$env:CHAT_HOME = "$HOME\.securechat_bob"
python client.py register bob pass2
python client.py login bob pass2
python client.py chat
[alice] hi
> alice: hello back
```

Inside chat: `<user>: <text>` sends (only the first `:` splits, so the text can contain
colons), `/quit` or Ctrl+Z+Enter exits. An incoming message can print over the `> `
prompt you are typing on; v0 accepts this, as the guide says.

Files:

```powershell
python client.py upload .\photo.png                   # uploaded photo.png (N bytes), id=5
python client.py ls                                   # FILENAME / SIZE / OWNER table
python client.py download photo.png -o photo_dl.png   # save under another name
Get-FileHash .\photo.png, .\photo_dl.png              # hashes must match
python client.py download photo.png --force           # overwrite an existing local file
```

Without `-o`, download saves to the bare file name in the current directory. If that
file already exists the client asks y/N (only when stdin is a terminal) and otherwise refuses.

Exit code is 0 on success, 1 on any failure.

## Tests

```powershell
python -m unittest -v test_client.py
```

Result on Windows 11 / Python 3.14.7 / websockets 17.4 / requests 2.34.2:
`Ran 30 tests ... OK` (run 4 times, no flakes).

The tests start three stubs on 127.0.0.1 with random ports:

- HTTP API stub, using the same status codes and error strings as `index.php`
  (200/400/401/409, "Existed username", "Missing token", "Invalid token").
- WebSocket relay stub with auth, auth_ok, error and msg, plus an offline error.
- TCP file stub with UPLOAD, DOWNLOAD and LIST. It writes the reply header in two
  halves and file data in 1000-byte pieces, so the client cannot get by with a single `recv`.

Covered:

- Host config: defaults, Tailscale preset by flag and by env, env overrides, flags beating env.
- register (200, duplicate 409, empty password 400), wrong login 401 writes no token,
  a good login writes the token, whoami, a token with a trailing `\r\n`, whoami
  before login, a forged token, and the API being down (friendly message, no traceback).
- Upload then download of about 300 KB of random binary (including `\n` and JSON-looking
  bytes) with a matching SHA-256; an empty file; only the basename is sent as `filename`;
  no overwrite without asking or `--force`; download not found; ls with the owner column;
  upload with an invalid token; missing local file; file service down; a truncated download
  (server announces 1000 bytes and sends 10), where the partial file is deleted.
- Chat: alice to bob and back, `/quit` and EOF, offline error, a malformed line that is
  not sent, relay frames without `"type"`, a bad token, the relay closing the connection
  while input is blocked, and the relay being unreachable.

Not covered:

- The real PHP API, relay and file service on the VMs (no network access from here).
  Stubs encode my reading of the guides, so a mismatch with the real servers would not show up.
- The real `StdinReader` (console input on a daemon thread). Tests inject lines through an
  `asyncio.Queue`. Interactive behaviour in a real PowerShell window has not been checked.
- The interactive y/N overwrite prompt itself (it is mocked).
- Tailscale/host-only routing and timeouts against a powered-off VM. Only "connection refused"
  on localhost is tested; the 5 s / 10 s timeouts are not.
- Very large files (GB range) and Unicode console output problems (`PYTHONUTF8`).

## Deviations from the guides

- Chat input uses a daemon thread feeding an `asyncio.Queue` instead of
  `asyncio.to_thread(input)`. Reason: `to_thread` workers are non-daemon threads, so
  when the relay closes the connection while `input()` is blocked, the process cannot
  exit until the user presses Enter. The idea is the same: input runs off the event loop.
- Extra commands and flags not in the guide: `config`, `--net`, `--home`,
  `download -o/--output`, `download -f/--force`.
- The client waits at most 10 s for `auth_ok`, so a silent relay cannot hang it.
- If sending the upload body fails (the server rejected the token and closed early), the
  client still tries to read the server's error header before reporting "upload interrupted".
- Download writes to `Path(filename).name` locally by default, so a remote name like
  `../x` is not followed on the laptop. This only affects where the laptop saves the file;
  the client still sends the name as typed, so the W10 path traversal demo against the
  server still works.
- One request per TCP connection. This works whether the server supports several requests
  per connection or only one.

## Inconsistencies between the guides (and index.php)

1. Default IPs. CLIENT_GUIDE's example defaults are the Tailscale addresses
   (`http://100.72.63.41:8080`). CHAT_RELAY_GUIDE uses `192.168.56.11`. This task asked for
   host-only defaults, so the code defaults to hostonly and `--net tailscale` switches.
2. Duplicate register message. CLIENT_GUIDE expects 409 "Username already exists";
   `index.php` returns 409 `"Existed username"`. The client just prints whatever the server sends.
3. Relay auth frame. CHAT_RELAY_GUIDE step 2 says the first message "is the token" (which
   could mean a bare string), but its protocol table and CLIENT_GUIDE use
   `{"type":"auth","token":"..."}`. The client sends the JSON form.
4. Relay message shape. The relay guide's prose (step 3) shows `{"to","text"}` and
   `{"from","text"}` without `type`; the table has `type: "msg"`. The client always sends
   `type: "msg"` and accepts incoming frames either way.
5. The offline notice has no defined format ("tell the sender bob is offline"). The client
   assumes `{"type":"error","error":"..."}` and prints any unknown frame as `[relay] <raw>`.
6. LIST. CLIENT_GUIDE calls `ls` "list my files" and shows `{filename,size}`. FILE_SERVICE_GUIDE
   returns every user's files with an `owner` field (intentional IDOR, W11). The client shows
   an OWNER column when the server sends one.
7. Error key naming differs by service: API `{"error"}`, relay `{"type":"error","error"}`,
   files `{"ok":false,"error"}`. This is consistent within each service, so it is not a bug.
8. `CHAT_HOME` is only mentioned in passing ("to change where the token is stored"). It is
   unclear whether it replaces `~` or `~/.securechat`. I treated it as the directory that
   directly holds `token`.
9. Several requests per TCP connection vs one is left open in FILE_SERVICE_GUIDE section 0.5
   ("choose one and note it in the report").
10. UPLOAD with a bad token: the file guide says the server replies with an error and closes
    without reading the body. On Windows that can surface as a connection reset before the
    client reads the reply, so the user may see "upload interrupted" instead of "invalid token".

## Open questions / uncertainties

- Whether the student's relay sends `auth_ok` with a `username` field. If it does not, the
  client prints `connected as ?` but still works.
- Whether DOWNLOAD's reply may carry extra fields, or send `size` as a string. The client
  does `int(reply["size"])`, so both an int and a numeric string work.
- Exit code after the relay drops the connection is 1, and after `/quit` it is 0. This is my choice.
- `requests` honours `HTTP_PROXY`/`HTTPS_PROXY` env vars; a system proxy could get in the way of
  plain-HTTP calls to the VMs. Not handled (v0, not in spec).
