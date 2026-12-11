# Test scripts and request files

Black-box tests run from the laptop against the two lab VMs (vm1 192.168.56.11: API v0 :8080, human v1 :8081, AI v1 :8082, relay :8765; vm2 192.168.56.12: file service v0 :9000, human v1 :9001, AI v1 :9002, hybrid :9003). Python stdlib only, except `relay_run.py`, which needs `websockets`. Test users: `demo2`, `demo3`, password `wonderland` (lab-only accounts).

These are test helpers, not graded code. The Python scripts were written by Claude Code and run by Ryan (see `../docs/AI_PROMPT_LOG.md` and the report, Section V-A).

| File | Use |
|---|---|
| `demo.py` | The live demo from the presentation: SQL injection login, stolen token on the file service, brute force, and the A1 header attack, against v0, human v1 and the hybrid. `--check` is a pre-flight check. |
| `test_files_v1.py` | Before/after test of the file service on all four ports: W10, W11, W12, W15, plus the A1 and A7 probes. |
| `relay_run.py` | Relay v0 walk-through: authentication, delivery, spoofed `from`, offline recipient, fake token. |
| `test_files.py` | First UPLOAD / LIST / DOWNLOAD test of file service v0 (Dec 6). |
| `test_auth.py`, `test_framing.py` | Step tests used while building file service v0 (token check, request framing). |
| `test_v0.py` | Smoke test of API v0. |
| `tcp_client.py` | Interactive raw-TCP client for trying the file service by hand. |
| `v1_api.http`, `relay_setup.http`, `demo_manual.http` | VS Code REST Client requests for the API (v0 vs v1, tokens for the relay, manual demo). |

Note: each run of `demo.py` adds failed v1 logins from the laptop's IP (the limit is 20 per IP per 15 minutes). Before another run, clear them on vm1 with `DELETE FROM login_attempts_v1;`.
