# Cloud API v1 (AI version) - notes

Hardened rewrite of the v0 cloud API (`cisc545_repo/index.php`). Same three endpoints and
request bodies, so v0 clients, the chat relay and the file service keep working.
Runs on port 8082 with its own tables (`users_aiv1`, `tokens_aiv1`, `login_attempts_aiv1`),
side by side with v0 and with the other v1.

Files:

- `index.php` - the API (router script for `php -S`)
- `schema_v1.sql` - the three new tables (v0 tables are not touched)
- `test_api_v1.py` - black-box test script (Python stdlib only)

## API

| Request | Success | Errors |
|---|---|---|
| `POST /register {"username","password"}` | `200 {"message":"Registered successfully","username"}` | `400` (bad JSON / bad username / bad password), `409 {"error":"username not available"}`, `413` |
| `POST /login {"username","password"}` | `200 {"token","token_type":"Bearer","expires_in":900,"expires_at"}` | `400`, `401 {"error":"invalid credentials"}`, `429 {"error":"too many attempts"}` + `Retry-After` |
| `GET /whoami` + `Authorization: Bearer <token>` | `200 {"username","expires_at"}` | `401 {"error":"invalid or expired token"}` |

Any database or PHP error returns `500 {"error":"internal error","request_id":"..."}`; the real
message goes to the PHP error log (stderr of `php -S`) with the same id. Every response carries
an `X-Request-Id` header.

Rules: username `^[a-z0-9_]{3,32}$`; password 8-72 bytes, no NUL byte. `expires_at` is ISO 8601 UTC.

## What each weakness maps to

| # | Fix in `index.php` |
|---|---|
| W1 SQLi | every query goes through `mysqli_prepare` + `mysqli_stmt_bind_param` (`db_exec`). The only values concatenated into SQL are code constants and a whitelisted column name. |
| W2 plaintext passwords | `password_hash(PASSWORD_BCRYPT, cost 12)` / `password_verify`; `password_needs_rehash` on successful login. Passwords > 72 bytes are rejected at register (bcrypt would silently truncate), and at login they are always treated as wrong. |
| W3 predictable token | `bin2hex(random_bytes(32))`; only `hash('sha256', token)` is stored; `/whoami` looks up by hash. Malformed bearer values are rejected before touching the DB. |
| W4 no expiry | `tokens_aiv1.expires_at` = issue time + 900 s; `/whoami` requires `expires_at > UTC_TIMESTAMP()`. Expired rows of a user are deleted on that user's next login. |
| W5 no rate limit | before the password check, `/login` refuses with `429` if the submitted username has >= 5 failures, or the client IP has >= 20 failures, in the last 15 minutes (sliding window). For the username counter, failures before that username's last successful login are ignored. A locked account is refused even with the correct password. Requests refused with 429 are not recorded, so hammering a lock does not extend it. `Retry-After` = seconds until the lock lifts. |
| W6 error leak | `mysqli_report(ERROR | STRICT)` + one top-level `try/catch (Throwable)`; `display_errors=0`; fixed messages only; `X-Powered-By` removed. |
| W16 login timing | unknown (or never-valid) usernames run `password_verify` against a fixed cost-12 dummy hash, so each `/login` that reaches the check does exactly one bcrypt verification; wrong user and wrong password return the same `401` body. Lockout is counted per submitted string, so non-existent names lock too. `/register` hashes the password before the INSERT, so "taken" and "created" also cost about the same. |

## Deploy on VM1 (192.168.56.11)

```bash
# 1. copy the folder to the VM, e.g. ~/cloud-api-aiv1/
#    (index.php and schema_v1.sql are the only files the server needs)

# 2. PHP needs the mysqli extension with mysqlnd (mysqli_stmt_get_result):
php -m | grep -E 'mysqli|mysqlnd'      # if missing: sudo apt install php-mysql

# 3. create the tables (as the existing app user)
mysql -u cloud -pcloudpass clouddb < ~/cloud-api-aiv1/schema_v1.sql

# 4. run
cd ~/cloud-api-aiv1
php -S 0.0.0.0:8082 index.php
```

DB settings default to `localhost / cloud / cloudpass / clouddb / 3306` and can be overridden with
`API_DB_HOST`, `API_DB_USER`, `API_DB_PASS`, `API_DB_NAME`, `API_DB_PORT`
(e.g. `API_DB_PASS=... php -S 0.0.0.0:8082 index.php`).

Point a client at v1 by changing the API base URL from `:8081`/v0 port to `:8082`. The relay and
file service only read `username` from `/whoami`, which is unchanged. Note that users registered
on v0 do not exist in v1 (different table, and v0 stored plaintext); register again on v1.

## Test

From any machine that can reach VM1 (the `--sql-cmd` part must run where `mysql` can reach the DB,
so simplest is to run the script on VM1 itself):

```bash
python3 test_api_v1.py --base http://127.0.0.1:8082 \
    --sql-cmd "mysql -u cloud -pcloudpass -N clouddb"
```

`--sql-cmd` lets the script read the tables (bcrypt hash present, only SHA-256 of token stored,
v0 `users` untouched), force a token to expire instead of waiting 15 minutes, and clear
`login_attempts_aiv1` between rate-limit tests. Warning: it runs `DELETE FROM login_attempts_aiv1`
(only this API's table), so do not run it during a live demo of the lockout. Without `--sql-cmd`
the DB checks, the IP-limit test and the timing test are skipped.

Manual checks:

```bash
B=http://192.168.56.11:8082
curl -s -X POST $B/register -d '{"username":"alice","password":"alicepass1"}'
T=$(curl -s -X POST $B/login -d '{"username":"alice","password":"alicepass1"}' | python3 -c 'import sys,json;print(json.load(sys.stdin)["token"])')
curl -s $B/whoami -H "Authorization: Bearer $T"
curl -s -X POST $B/login -d "{\"username\":\"alice' -- \",\"password\":\"x\"}"     # 401
for i in 1 2 3 4 5 6; do curl -s -o /dev/null -w '%{http_code}\n' -X POST $B/login -d '{"username":"alice","password":"wrong"}'; done   # 401 x5, then 429
```

## How it was tested here (Windows laptop, no PHP/MySQL installed)

Docker Desktop was used; nothing was downloaded into the repo. Images: `php:8.5-cli` (8.5.13)
plus `docker-php-ext-install mysqli` (built from a Dockerfile in a temp directory), and
`mysql:8.4`. The v0 `schema.sql` and `schema_v1.sql` were loaded into a fresh `clouddb`,
`index.php` was served with `php -S 0.0.0.0:8082 index.php` with the folder mounted read-only,
then `test_api_v1.py` was run from Windows with
`--sql-cmd "docker exec -i aiv1-mysql mysql -ucloud -pcloudpass -N clouddb"`.

Result: 42 passed, 0 failed. Timing (50 rounds each, same machine): known user wrong password
266.6 ms (sd 12.5), unknown user 266.3 ms (sd 12.5).

Also checked by hand: a second instance with a wrong DB password returns
`500 {"error":"internal error","request_id":"..."}` and the access-denied message appears only in
the server log with the same id; a 72-byte password plus one extra character is rejected at login;
a password containing NUL fails cleanly. Containers, network and the test image were removed
afterwards. The dummy bcrypt hash in `index.php` was generated with PHP 8.5.13 in that container.

## Things I am unsure about / limitations

- Status code of `/register`: kept `200` like v0 (not `201`) so v0 clients that check for 200 keep
  working. Taken names return `409` with a fixed message, as in v0. Hiding "name taken" behind a
  generic `400` only helps together with a register rate limit, which is out of scope for this
  version, so username enumeration through `/register` remains possible (known residual).
- Race in the rate limit: the "count failures, then record" sequence is not atomic. With the
  default single-process `php -S` requests are serialized so it is exact; if
  `PHP_CLI_SERVER_WORKERS` is set > 1, parallel guesses could slightly exceed 5 per window.
  `GET_LOCK` per username would fix it.
- Client IP is `REMOTE_ADDR`. `X-Forwarded-For` is ignored on purpose because there is no proxy
  in this scope; if Caddy is put in front later, the IP logic must change (otherwise all clients
  share 127.0.0.1 and the 20-per-IP limit hits everyone).
- Intentional side effect of per-username lockout: anyone can lock a victim's name for 15 minutes
  by sending 5 wrong passwords (same trade-off as the design doc).
- Token expiry is written using PHP's clock and checked with MySQL's `UTC_TIMESTAMP()`; fine when
  both run on VM1, would need synced clocks otherwise.
- Expired tokens are deleted only when the same user logs in again; `login_attempts_aiv1` rows
  older than one day are pruned on about 1% of logins. There is no logout/revocation (out of scope).
- Timing equality covers the `/login` password path. Requests refused with `429` skip bcrypt and
  return fast, but they reveal nothing about existence because the lock applies to any string.
  Usernames that fail the format regex skip the SELECT (not the bcrypt); such names cannot exist.
- Not tested on the real VM's PHP build (Ubuntu package). Only needs mysqli + mysqlnd, which
  `php-mysql` provides.
