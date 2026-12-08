"""Black-box tests for the AI cloud API v1 (stdlib only, Python 3.10+).

Usage:
    python test_api_v1.py --base http://192.168.56.11:8082 \
        --sql-cmd "mysql -u cloud -pcloudpass -N clouddb"

--sql-cmd is optional. It is a shell command that reads SQL on stdin and prints rows
(tab separated, no header). It is used to check what is stored in the database, to force a
token to expire (instead of waiting 15 minutes) and to clear this client's login attempts
between the rate-limit tests. Without it those tests are skipped, and the IP limit
(20 failures / 15 min) may make later tests return 429 if the script is re-run quickly.
"""

import argparse
import hashlib
import json
import re
import secrets
import statistics
import subprocess
import sys
import time
import urllib.error
import urllib.request

PASSED = 0
FAILED = 0
SKIPPED = 0


def check(name, cond, detail=""):
    global PASSED, FAILED
    if cond:
        PASSED += 1
        print(f"PASS  {name}")
    else:
        FAILED += 1
        print(f"FAIL  {name}  {detail}")


def skip(name, why):
    global SKIPPED
    SKIPPED += 1
    print(f"SKIP  {name}  ({why})")


class Api:
    def __init__(self, base):
        self.base = base.rstrip("/")

    def call(self, method, path, body=None, raw=None, headers=None):
        data = raw if raw is not None else (None if body is None else json.dumps(body).encode("utf-8"))
        req = urllib.request.Request(self.base + path, data=data, method=method)
        if data is not None:
            req.add_header("Content-Type", "application/json")
        for k, v in (headers or {}).items():
            req.add_header(k, v)
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                status, hdrs, text = r.status, dict(r.headers), r.read().decode("utf-8")
        except urllib.error.HTTPError as e:
            status, hdrs, text = e.code, dict(e.headers), e.read().decode("utf-8")
        try:
            js = json.loads(text) if text else None
        except ValueError:
            js = None
        return status, js, hdrs, text

    def register(self, u, p):
        return self.call("POST", "/register", {"username": u, "password": p})

    def login(self, u, p):
        return self.call("POST", "/login", {"username": u, "password": p})

    def whoami(self, token):
        return self.call("GET", "/whoami", headers={"Authorization": f"Bearer {token}"})


class Sql:
    def __init__(self, cmd):
        self.cmd = cmd

    def run(self, sql):
        out = subprocess.run(self.cmd, input=sql, shell=True, capture_output=True,
                             text=True, encoding="utf-8", timeout=30)
        if out.returncode != 0:
            raise RuntimeError(f"sql-cmd failed: {out.stderr.strip()}")
        return [line.split("\t") for line in out.stdout.splitlines() if line.strip()]

    def scalar(self, sql):
        rows = self.run(sql)
        return rows[0][0] if rows else None


def no_sql_leak(text):
    return not re.search(r"SQL|mysqli|syntax|Warning|Fatal|Stack trace|\.php", text or "", re.I)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", default="http://127.0.0.1:8082")
    ap.add_argument("--sql-cmd", default=None)
    ap.add_argument("--timing-rounds", type=int, default=30)
    args = ap.parse_args()

    api = Api(args.base)
    sql = Sql(args.sql_cmd) if args.sql_cmd else None
    run_id = secrets.token_hex(3)
    alice, alice_pw = f"alice_{run_id}", "correct horse 1"
    bob = f"bob_{run_id}"

    def clear_attempts():
        if sql:
            sql.run("DELETE FROM login_attempts_aiv1;")

    clear_attempts()

    # --- Routing, input validation, generic errors (W6) ---------------------------------
    s, js, _, t = api.call("GET", "/nope")
    check("unknown path -> 404", s == 404, (s, t))
    s, js, h, t = api.call("GET", "/login")
    check("GET /login -> 405", s == 405, (s, t))
    s, js, _, t = api.call("POST", "/register", raw=b"{not json")
    check("malformed JSON -> 400 generic", s == 400 and no_sql_leak(t), (s, t))
    s, js, _, t = api.call("POST", "/register", {"username": ["x"], "password": {"a": 1}})
    check("non-string fields -> 400", s == 400 and no_sql_leak(t), (s, t))
    s, js, _, t = api.call("POST", "/login", {"username": "x"})
    check("missing password -> 400", s == 400, (s, t))
    s, js, _, t = api.call("POST", "/register", raw=b'{"username":"' + b"a" * 20000 + b'"}')
    check("oversized body -> 413", s == 413, (s, t))

    # --- Register ------------------------------------------------------------------------
    s, js, _, t = api.register(alice, alice_pw)
    check("register -> 200", s == 200 and js.get("username") == alice, (s, t))
    s, js, _, t = api.register(alice, "another password")
    check("duplicate register -> 409", s == 409 and no_sql_leak(t), (s, t))
    s, js, _, t = api.register("alice' -- ", "password123")
    check("SQLi-shaped username rejected at register -> 400", s == 400 and no_sql_leak(t), (s, t))
    s, js, _, t = api.register(f"short_{run_id}", "1234567")
    check("7-byte password -> 400", s == 400, (s, t))
    s, js, _, t = api.register(f"long_{run_id}", "x" * 73)
    check("73-byte password -> 400", s == 400, (s, t))
    s, js, _, t = api.register(bob, "bob password 1")
    check("register bob -> 200", s == 200, (s, t))

    # --- Login + whoami (W3) -----------------------------------------------------------------
    s, js, _, t = api.login(alice, alice_pw)
    token = (js or {}).get("token", "")
    check("login -> 200 with token", s == 200 and bool(token), (s, t))
    check("token is 64 hex chars (256-bit)", re.fullmatch(r"[0-9a-f]{64}", token or "") is not None, token)
    check("expires_in == 900", (js or {}).get("expires_in") == 900, js)
    s2, js2, _, _ = api.login(alice, alice_pw)
    check("two logins give different tokens", s2 == 200 and js2.get("token") != token)

    s, js, _, t = api.whoami(token)
    check("whoami -> username", s == 200 and js.get("username") == alice, (s, t))
    check("whoami has expires_at", bool((js or {}).get("expires_at")), js)
    s, js, _, t = api.call("GET", "/whoami")
    check("whoami without header -> 401", s == 401, (s, t))
    s, js, _, t = api.whoami(f"{alice}_{int(time.time())}")
    check("v0-style predictable token -> 401", s == 401, (s, t))
    s, js, _, t = api.whoami(secrets.token_hex(32))
    check("random unknown token -> 401", s == 401, (s, t))
    s, js, _, t = api.whoami("' OR '1'='1")
    check("SQLi in bearer token -> 401", s == 401 and no_sql_leak(t), (s, t))

    # --- SQL injection on login (W1) ---------------------------------------------------------
    for payload in [f"{alice}' -- ", f"{alice}'#", "' OR '1'='1", "' OR 1=1 -- ", f"{alice}' AND '1'='1"]:
        s, js, _, t = api.login(payload, "whatever")
        check(f"SQLi login {payload!r} -> 401", s == 401 and no_sql_leak(t), (s, t))
    clear_attempts()

    # --- Storage checks (W2, W3) and expiry (W4) ---------------------------------------------
    if sql:
        pw_hash = sql.scalar(f"SELECT pw_hash FROM users_aiv1 WHERE username='{alice}';")
        check("password stored as bcrypt cost 12", (pw_hash or "").startswith("$2y$12$"), pw_hash)
        n_raw = sql.scalar(f"SELECT COUNT(*) FROM tokens_aiv1 WHERE token_hash='{token}';")
        sha = hashlib.sha256(token.encode()).hexdigest()
        n_sha = sql.scalar(f"SELECT COUNT(*) FROM tokens_aiv1 WHERE token_hash='{sha}';")
        check("raw token not stored, SHA-256 stored", n_raw == "0" and n_sha == "1", (n_raw, n_sha))
        sql.run(f"UPDATE tokens_aiv1 SET expires_at = UTC_TIMESTAMP() - INTERVAL 1 SECOND "
                f"WHERE token_hash='{sha}';")
        s, js, _, t = api.whoami(token)
        check("expired token -> 401", s == 401, (s, t))
        s, js, _, t = api.whoami(js2["token"])
        check("other (unexpired) token still valid", s == 200, (s, t))
        n_v0 = sql.scalar(f"SELECT COUNT(*) FROM users WHERE username='{alice}';")
        check("v0 users table untouched", n_v0 == "0", n_v0)
    else:
        skip("storage/expiry checks", "no --sql-cmd")

    # --- Rate limiting (W5) -------------------------------------------------------------------
    clear_attempts()
    for i in range(5):
        s, _, _, t = api.login(bob, f"wrong{i}")
        if s != 401:
            break
    check("5 wrong passwords -> 401 each", s == 401, (s, t))
    s, js, h, t = api.login(bob, "bob password 1")
    retry = int(h.get("Retry-After", "0") or 0)
    check("6th attempt with CORRECT password -> 429", s == 429, (s, t))
    check("429 has Retry-After in (0, 900]", 0 < retry <= 900, h.get("Retry-After"))
    s, js, _, t = api.login(alice, alice_pw)
    check("another user is not affected by bob's lock", s == 200, (s, t))

    ghost = f"ghost_{run_id}"
    for i in range(5):
        api.login(ghost, f"x{i}")
    s, _, _, t = api.login(ghost, "x")
    check("non-existent username is locked the same way -> 429", s == 429, (s, t))

    if sql:
        clear_attempts()
        statuses = [api.login(f"ip_{run_id}_{i}", "wrongpass")[0] for i in range(20)]
        check("20 failures over different usernames -> all 401", all(x == 401 for x in statuses), statuses)
        s, _, _, t = api.login(alice, alice_pw)
        check("21st attempt from same IP (correct password) -> 429", s == 429, (s, t))
        clear_attempts()
        s, _, _, t = api.login(alice, alice_pw)
        check("after the window clears, login works again", s == 200, (s, t))
        # Lock must lift when failures age out of the 15-minute window.
        sql.run(f"INSERT INTO login_attempts_aiv1 (username, ip, success, at) VALUES "
                + ",".join([f"('{bob}','10.9.9.9',0,UTC_TIMESTAMP(6) - INTERVAL 16 MINUTE)"] * 5) + ";")
        s, _, _, t = api.login(bob, "bob password 1")
        check("failures older than 15 min do not lock", s == 200, (s, t))
    else:
        skip("IP limit / window tests", "no --sql-cmd")

    # --- Timing: existing vs non-existing username (W16) ---------------------------------------
    if sql:
        clear_attempts()
        t_known, t_unknown = [], []
        for i in range(args.timing_rounds):
            if i % 4 == 0:
                clear_attempts()      # stay below both limits during the measurement
            a = time.perf_counter(); s1, js1, _, b1 = api.login(alice, f"wrong-{i}"); t_known.append(time.perf_counter() - a)
            a = time.perf_counter(); s2, js2, _, b2 = api.login(f"nouser_{run_id}_{i}", f"wrong-{i}"); t_unknown.append(time.perf_counter() - a)
            if s1 != 401 or s2 != 401 or js1 != js2:
                check("timing round responses identical", False, (s1, b1, s2, b2))
                break
        mk, mu = statistics.mean(t_known) * 1000, statistics.mean(t_unknown) * 1000
        sk, su = statistics.stdev(t_known) * 1000, statistics.stdev(t_unknown) * 1000
        print(f"INFO  timing known user   mean {mk:.1f} ms (sd {sk:.1f})")
        print(f"INFO  timing unknown user mean {mu:.1f} ms (sd {su:.1f})")
        check("known vs unknown username mean time within 15%", abs(mk - mu) / max(mk, mu) < 0.15, (mk, mu))
        clear_attempts()
    else:
        skip("timing test", "no --sql-cmd (would hit the IP limit)")

    print(f"\n{PASSED} passed, {FAILED} failed, {SKIPPED} skipped")
    return 1 if FAILED else 0


if __name__ == "__main__":
    sys.exit(main())
