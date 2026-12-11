# v1 Security Design — Secure Distributed Chat and File Sharing System with E2EE

CISC 545, Fall 2026, Group G2 (defense side). Version 1.0, 2026-11-29.

Status: this is a design document. Nothing described here is implemented yet. At the time of writing, the v0 cloud API (`/register`, `/login`, `/whoami`) is running; the v0 chat relay and v0 file service are specified in their guides but not yet built. Weaknesses W7–W15 are therefore designed against the documented v0 protocols, not against running code.

## 1. Context and goals

The system has four parts:

| Part | Host | v0 transport | Data store |
|---|---|---|---|
| Cloud API (PHP) — accounts, tokens | VM1 `192.168.56.11` / Tailscale `100.72.63.41` | HTTP | MySQL `clouddb` |
| Chat relay (Python, `websockets`) | VM1 | WebSocket (`ws://`) | MySQL `chatdb` |
| File service (Python, raw TCP) | VM2 `192.168.56.12` / Tailscale `100.122.86.85` | TCP, 1-line JSON header + `size` bytes | PostgreSQL `filedb` + `~/storage/` |
| Client (Python CLI) | Windows laptop `192.168.56.1` | — | local files |

v0 is deliberately weak (W1–W16, Section 3). v1 must make every v0 attack fail, while running next to v0 so that each attack can be shown on both versions in the same session. v1 goals:

1. Message and file contents are confidential and tamper-evident even against the servers (end-to-end encryption).
2. All network traffic is encrypted and server-authenticated (TLS with a lab CA).
3. Authentication resists SQL injection, credential guessing, token guessing and token theft.
4. Every v1 fix has an attack re-run that is expected to fail with a specific, observable result.

## 2. Threat model

### 2.1 Assets

| Asset | Where it lives | Why it matters |
|---|---|---|
| Chat message contents | client, relay (in transit), `chatdb` | primary confidentiality goal |
| File contents and filenames | client, file service, VM2 disk, `filedb` | primary confidentiality goal |
| Account passwords | client (typed), API (transiently), `clouddb` | account takeover, reuse on other sites |
| Access and refresh tokens | client disk, API, relay/file service (in transit) | session hijacking |
| Users' long-term private keys | client disk only | decrypts all of that user's messages and files |
| Public key directory | `clouddb` | a swapped key enables a man-in-the-middle on E2EE |
| Availability of login and services | API, relay, file service | lockout and disk-filling attacks |

### 2.2 Attackers

A1 — Network attacker. Sits on the VirtualBox host-only network (`192.168.56.0/24`) or between Tailscale endpoints and their local services. Can passively capture all packets (Wireshark/scapy on the "Ethernet 2" adapter or a VM interface) and actively intercept, modify, drop and replay traffic (for example by putting an intercepting proxy such as mitmproxy in the path). Note: Tailscale already wraps traffic between nodes in WireGuard, so on the Tailscale path the realistic capture point is the endpoint itself; v1 does not rely on Tailscale for confidentiality and treats both paths as hostile.

A2 — Other authenticated users. Hold a valid account and token (for example "bob"). Try to read or overwrite another user's files (IDOR, path traversal, name collision), impersonate another user in chat, replay messages, exhaust disk or lock other users out.

A3 — Malicious or compromised server. Full control over the cloud API, relay and file service processes and their databases (simulated by the defense team reading the DB or patching the relay). Can read everything stored, change any stored data, drop, delay, reorder and replay traffic, and hand out wrong public keys.

A4 — Unauthenticated remote attacker. Can reach the API and services over the network and attempts SQL injection, brute force, token guessing and username enumeration.

### 2.3 Out of scope

- SSH access and the operating systems of VM1/VM2 (weak Ubuntu passwords, sudo, kernel). An attacker with root on a VM is modelled as A3, not as an OS attack.
- The client laptop's OS and malware on it. If the endpoint is compromised, E2EE cannot help.
- Tailscale and VirtualBox themselves, the lab CA's private key (assumed kept offline on the laptop), physical attacks, side channels beyond login timing.
- Large-scale DoS. We cap resource use per request and per user, but do not defend against flooding.

### 2.4 What a malicious server can and cannot learn in v1

Can learn or do (honest limitations):

- Metadata: who talks to whom, when, how often, online/offline times, client IP addresses.
- Approximate message lengths (plaintext is padded to 256-byte buckets, so only the bucket leaks) and file sizes (exact to within one 64 KiB chunk plus overhead), number of files per user, and who a file has been shared with.
- Account passwords as they arrive at login. TLS protects them on the wire and password hashing protects a stolen database, but a live malicious API sees the password in clear. The E2EE private key is protected by a separate passphrase that is never sent.
- Public keys, and it can serve a substituted public key the first time a user looks up a contact. Trust-on-first-use cannot detect this; only the out-of-band fingerprint check can (Section 5.3).
- It can drop, delay or refuse to deliver messages and files, delete stored files, and lock accounts. Drops are not detected.
- It can issue itself a valid token for any user and connect to the relay as that user, but it still cannot produce a ciphertext that the recipient accepts as coming from that user.

Cannot do (if the crypto and the fingerprint check are used correctly):

- Read message contents, file contents or filenames.
- Modify a message or file without the recipient's client detecting it (Poly1305 authentication fails).
- Forge a message "from alice" without alice's private key.
- Replay an old message without the recipient's client rejecting it (Section 5.4).
- Recover passwords from a stolen `users_v1` table quickly (bcrypt, cost 12), or use a stolen `sessions_v1` table to hijack sessions (only token hashes are stored).

## 3. Weakness-to-fix map with verification

Every row is re-run on v0 (attack expected to succeed) and on v1 (attack expected to fail). "Expected on v1" is what the report screenshot/log should show.

| # | v0 weakness | v1 fix | Verification on v1 (attack re-run → expected result) |
|---|---|---|---|
| W1 | SQL built by string concatenation; login bypass with `alice' -- ` | All queries via `mysqli_prepare` + `bind_param` (PHP), `%s` parameters in pymysql/psycopg; strict input validation of `username` (`^[a-z0-9_]{3,32}$`) | `attacks/sqli_login.py` against `:8443` → `401 {"error":"invalid credentials"}` for every payload; `audit_log_v1` shows `login_fail` with the payload as the attempted username; no rows dumped |
| W2 | Plaintext passwords in `users` | `password_hash(PASSWORD_DEFAULT, cost 12)` / `password_verify`, `password_needs_rehash` on login | Dump `users_v1` (as DB admin, simulating a leak) → only `$2y$12$...` strings; a wordlist crack of one hash runs at roughly tens of guesses per second per core instead of instant lookup |
| W3 | Predictable token `username_timestamp` | `bin2hex(random_bytes(32))` (256-bit) access and refresh tokens; only SHA-256 hashes stored | `attacks/token_guess.py` (try `alice_<t>` around login time) → 0 valid tokens, every try `401 invalid or expired token`; issued tokens are 64 random hex characters |
| W4 | Tokens never expire, no revocation | Access token 15 min, refresh token 7 days with rotation and reuse detection, `/logout` revokes the session; relay and file service re-check expiry | Replay a captured access token after 16 min → `401`; call `/whoami` right after `/logout` → `401`; reuse an already-rotated refresh token → `401` and the whole session family is revoked (`audit_log_v1`: `refresh_reuse`); an open relay socket is closed at token expiry |
| W5 | No login rate limit | 5 failed logins per username in 15 min → temporary lock; 20 failures per IP in 15 min → `429`; `/register` 5 per IP per hour | `attacks/bruteforce.py` → attempts 1–5 get `401`, attempt 6 onward `429 {"error":"too many attempts"}` with `Retry-After`, even when the correct password is in the list; the run tries at most 5 passwords per 15 min |
| W6 | `mysqli_error` returned to client | Fixed generic messages; details logged server-side with a request id | Send `'` and other malformed input → `400`/`401` with a generic message, no SQL text; the matching request id appears in the server error log |
| W7 | HTTP / WS / TCP in clear | HTTPS (Caddy) for the API, `wss://` for the relay, TLS for the file service; client verifies against the lab CA | Wireshark on the host-only adapter during login + chat + upload → only TLS handshakes and Application Data; `frame contains "Bearer"` and `frame contains "hello"` match 0 frames. Active MITM with mitmproxy → client aborts with `CERTIFICATE_VERIFY_FAILED` and sends nothing |
| W8 | Relay stores and can read message bodies | E2EE with PyNaCl `Box`; `messages_v1` stores only ciphertext | `SELECT ct FROM messages_v1` → base64 blobs; no plaintext word typed in the chat appears anywhere in `chatdb` or relay logs |
| W9 | No replay protection | Inside the encrypted payload: random `msg_id`, per-sender counter, timestamp; recipient rejects old counter or out-of-window time; relay rejects duplicate `msg_id` | Network replay is blocked by TLS (W7). To test replay by a malicious relay, a test hook re-sends a stored ciphertext to the recipient → recipient client prints `rejected: replayed message from alice (ctr 17 <= 17)` and does not display it; resubmitting the same frame to the relay → `{"type":"error","error":"duplicate message"}` |
| W10 | Path traversal via `filename` | Server never builds paths from client input: stored as `storage_v1/<uuid4>.bin`; clients refer to files by server-issued UUID; resolved path checked to be inside `storage_v1` | `attacks/path_traversal.py`: DOWNLOAD with `file_id` = `../../../etc/passwd` → `{"ok":false,"error":"not found"}` (fails UUID validation); UPLOAD can no longer choose any path |
| W11 | IDOR on DOWNLOAD / LIST | Authorization by `owner` taken from the verified token, plus explicit share grants in `file_keys_v1` | bob DOWNLOADs alice's `file_id` → `{"ok":false,"error":"not found"}` (same reply as a non-existent id, so ids cannot be probed); bob's LIST contains only his own and shared-to-him files |
| W12 | Unbounded upload `size`, no timeouts | Header line max 4 KiB; max file 50 MiB; per-user quota 200 MiB; socket idle timeout 30 s; TLS handshake timeout 10 s | Header with `size` = 50 GB → `{"ok":false,"error":"too large"}` before any body byte is read, connection closed; idle connection holding the socket → closed after 30 s; disk usage unchanged |
| W13 | Files stored in plaintext on VM2 | Client encrypts the file before upload (per-file key, chunked `SecretBox`, key wrapped with `Box`) | `xxd storage_v1/<uuid>.bin | head` and `file` → random-looking data, no recognizable header; the original filename appears nowhere on VM2 |
| W14 | File service TCP without TLS | `ssl.SSLContext` server side, verified client side | Same capture test as W7 on port 9001 → no token, no file bytes in clear; a plain `nc vm2 9001` session gets a TLS alert, not a JSON reply |
| W15 | Same-name upload overwrites another user's file | Server-generated UUID per upload; filename is only an encrypted label | bob uploads a file also named `secret.txt` → new `file_id`; alice's file downloads with an unchanged SHA-256 |
| W16 | Username enumeration (`409` on register, login timing) | Login runs `password_verify` against a dummy hash when the user does not exist; identical error body for wrong user and wrong password; lockout counted per submitted username whether or not it exists; `/register` rate-limited | 200 timed logins (100 existing, 100 non-existing usernames) → mean response times within noise (numbers to be reported); 6 non-existent usernames tried 5 times each also get `429`; `/register` scan stops after 5 attempts per hour per IP. Residual: `/register` must still say "name taken" to a legitimate user, so slow enumeration remains possible (Section 4.6) |

## 4. Cloud API v1

### 4.1 Deployment

PHP built-in server bound to loopback only: `php -S 127.0.0.1:8081 -t ~/cloud-api-v1 ~/cloud-api-v1/index.php`. Caddy terminates TLS on `0.0.0.0:8443` and reverse-proxies to `127.0.0.1:8081`. Port 8081 is never reachable from the network. The v1 API connects to MySQL as a separate least-privilege user `cloud_v1` (Section 7).

Because PHP only sees Caddy as the peer, the client IP for rate limiting is taken from `X-Forwarded-For` only when `REMOTE_ADDR` is `127.0.0.1`; otherwise the header is ignored. Caddy limits request bodies to 16 KiB.

### 4.2 Endpoints

Paths stay the same as v0; the version is selected by port. All bodies are JSON. Authenticated endpoints take `Authorization: Bearer <access_token>`.

| Method, path | Auth | Request | Success | Errors |
|---|---|---|---|---|
| `POST /register` | — | `{username, password}` | `201 {"message":"registered"}` | `400 {"error":"registration failed"}`, `429` |
| `POST /login` | — | `{username, password}` | `200 {access_token, access_expires_in: 900, refresh_token, refresh_expires_in: 604800, token_type: "Bearer"}` | `401 {"error":"invalid credentials"}`, `429 {"error":"too many attempts"}` + `Retry-After` |
| `POST /refresh` | — | `{refresh_token}` | `200` new access + refresh pair; old refresh token revoked | `401 {"error":"invalid or expired token"}` |
| `POST /logout` | Bearer | — | `204`; the session (access + refresh) is revoked | `401` |
| `GET /whoami` | Bearer | — | `200 {username, expires_at}` | `401 {"error":"invalid or expired token"}` |
| `PUT /keys` | Bearer | `{public_key}` (base64, 32 bytes) | `201` | `400` bad key, `409 {"error":"key already set"}` |
| `GET /keys/{username}` | Bearer | — | `200 {username, public_key, created_at}` | `404 {"error":"not found"}` |
| `GET /audit` | Bearer | `?limit=50` | `200 {"events":[{event, ip, at}]}` for the caller's own account only | `401` |

The relay and file service call `/whoami` to verify a token and use `expires_at` to know when to end the session.

### 4.3 Schema (MySQL `clouddb`, new tables beside v0)

```sql
CREATE TABLE users_v1 (
  id INT AUTO_INCREMENT PRIMARY KEY,
  username VARCHAR(32) NOT NULL UNIQUE,
  pw_hash VARCHAR(255) NOT NULL,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE sessions_v1 (
  id INT AUTO_INCREMENT PRIMARY KEY,
  user_id INT NOT NULL,
  family_id CHAR(32) NOT NULL,            -- same for every rotation of one login
  access_hash CHAR(64) NOT NULL UNIQUE,   -- SHA-256 hex of the access token
  access_expires DATETIME NOT NULL,
  refresh_hash CHAR(64) NOT NULL UNIQUE,
  refresh_expires DATETIME NOT NULL,
  revoked_at DATETIME NULL,
  created_ip VARCHAR(45) NOT NULL,
  FOREIGN KEY (user_id) REFERENCES users_v1(id),
  INDEX (family_id)
);
CREATE TABLE public_keys_v1 (
  user_id INT PRIMARY KEY,
  public_key CHAR(44) NOT NULL,           -- base64 of 32-byte X25519 key
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (user_id) REFERENCES users_v1(id)
);
CREATE TABLE login_attempts_v1 (
  id BIGINT AUTO_INCREMENT PRIMARY KEY,
  username VARCHAR(64) NOT NULL,          -- as submitted, even if no such user
  ip VARCHAR(45) NOT NULL,
  success TINYINT NOT NULL,
  at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  INDEX (username, at), INDEX (ip, at)
);
CREATE TABLE audit_log_v1 (
  id BIGINT AUTO_INCREMENT PRIMARY KEY,
  user_id INT NULL,
  username_attempted VARCHAR(64) NULL,
  event VARCHAR(32) NOT NULL,  -- register, login_ok, login_fail, lockout, refresh,
                               -- refresh_reuse, logout, key_upload
  ip VARCHAR(45) NOT NULL,
  at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  INDEX (user_id, at)
);
```

### 4.4 Passwords and tokens

- Passwords: `password_hash($pw, PASSWORD_DEFAULT, ['cost' => 12])`, checked with `password_verify`. Length 8–72 bytes (bcrypt truncates beyond 72, so longer input is rejected rather than silently cut).
- Tokens: `bin2hex(random_bytes(32))` for both access and refresh tokens. The database stores `hash('sha256', $token)`, never the token itself; lookups are by hash.
- TTLs: access 15 min, refresh 7 days. Expiry is checked in SQL (`access_expires > NOW() AND revoked_at IS NULL`).
- Refresh rotation: `/refresh` marks the presented session row revoked and inserts a new row with the same `family_id`. If a refresh token that is already revoked is presented again, that indicates theft: all rows of the family are revoked and `refresh_reuse` is logged.
- Revocation: `/logout` sets `revoked_at` on the current session. The relay and file service see the revocation the next time they call `/whoami` (on connect and on `reauth`); the relay also closes sockets at `expires_at`, so a revoked session survives on an open socket for at most 15 minutes.

### 4.5 Rate limiting and lockout

Before checking the password, `/login` counts failures in `login_attempts_v1`:

- per submitted username: failures in the last 15 min after the last successful login ≥ 5 → `429`;
- per IP: failures in the last 15 min ≥ 20 → `429`.

The window is sliding, so a lock lifts on its own when the oldest counted failure is older than 15 min. `/register` allows 5 requests per IP per hour; `/refresh` 60 per IP per 15 min. Known side effect: an attacker can deliberately lock a victim's username for 15 minutes. We accept this (temporary, logged in the audit log) instead of permanent lockout.

### 4.6 Error handling and username enumeration

- Each error type has one fixed message (table in 4.2). Database errors return `500 {"error":"internal error","request_id":"..."}`; the real `mysqli_error` goes to the PHP error log with the same id. `mysqli_report(MYSQLI_REPORT_ERROR | MYSQLI_REPORT_STRICT)` is caught by a top-level handler.
- Login: if the username does not exist, `password_verify` is still run against a fixed dummy bcrypt hash of the same cost, so both paths take about the same time and return the same `401` body.
- Lockout counts failures per submitted string, so a non-existent username gets locked exactly like a real one.
- Register: a legitimate user must learn that a name is taken, so `/register` cannot hide it completely. v1 returns one generic `400 registration failed` for any rejection (taken, invalid characters, weak password; the client lists the rules) and rate-limits by IP. This turns bulk enumeration into a slow one; it does not eliminate it. Key lookup (`GET /keys/{username}`) also reveals existence but requires a valid token, is rate-limited, and is logged.

## 5. End-to-end encryption

### 5.1 Primitives

PyNaCl (libsodium), no hand-written crypto:

- `nacl.public.Box`: X25519 key agreement + XSalsa20-Poly1305 authenticated encryption, used for chat messages and for wrapping file keys.
- `nacl.secret.SecretBox`: XSalsa20-Poly1305 with a 32-byte key, used for file chunks and for local key storage.
- `nacl.pwhash.argon2id`: derives a local key-encryption key from the user's passphrase.

### 5.2 Key generation and storage on the client

1. After the first successful v1 login, the client generates `PrivateKey.generate()` and uploads the public key with `PUT /keys`. The private key never leaves the laptop.
2. The private key is stored in `~/.securechat_v1/<username>/identity.json`, encrypted: `kek = argon2id.kdf(32, passphrase, salt, OPSLIMIT_MODERATE, MEMLIMIT_MODERATE)`, then `SecretBox(kek).encrypt(sk)`. The file holds the public key, salt, limits and sealed private key. The passphrase is separate from the account password and is never sent anywhere.
3. The same `kek` encrypts the local session file (access/refresh token), so a copied token file is useless without the passphrase.
4. One key pair per account, no rotation in v1. `PUT /keys` returns `409` once a key exists, so a stolen token cannot silently replace the victim's key in the directory.

### 5.3 Public key directory and key verification

The cloud API is the directory, but it is not trusted (A3). The client therefore uses trust-on-first-use plus a fingerprint check:

- Fingerprint = first 16 bytes of SHA-256(public key), shown as 8 groups of 4 hex characters, for example `3f9a 0c41 ...`.
- On first contact with bob, the client fetches bob's key, pins it in `~/.securechat_v1/<me>/known_keys.json`, and prints bob's fingerprint with a note to compare it out of band (in person, phone call). `python client.py fingerprint` shows your own; `python client.py verify bob` marks the pin as verified after the comparison.
- On every later lookup, if the server returns a different key than the pinned one, the client refuses to encrypt or decrypt for that contact and prints a key-change warning. Re-pinning requires an explicit `python client.py trust bob --reset`.
- Limitation: if the server substitutes bob's key at first contact and the users skip the fingerprint comparison, the server can man-in-the-middle that conversation. This is the standard TOFU trade-off (same as SSH host keys).

### 5.4 Chat messages, nonces and replay protection

Inner plaintext (built by alice's client, then padded with spaces to a multiple of 256 bytes):

```json
{"v":1,"from":"alice","to":"bob","msg_id":"<32 hex, random>","ctr":17,"ts":1764400000,"text":"hi"}
```

Encryption: `Box(alice_sk, bob_pk).encrypt(plaintext)`. PyNaCl generates a fresh random 24-byte nonce for each call and prepends it to the ciphertext; with 192-bit nonces, random generation makes reuse negligible, so no nonce state is needed.

Relay frames (over `wss://`):

| Direction | Frame |
|---|---|
| C→S first | `{"type":"auth","token":"..."}` → `{"type":"auth_ok","username":"alice","expires_at":...}` |
| C→S | `{"type":"msg","to":"bob","msg_id":"...","ct":"<base64 nonce||ciphertext>"}` |
| S→C | `{"type":"msg","from":"alice","msg_id":"...","ct":"..."}` |
| C→S | `{"type":"reauth","token":"<new access token>"}` before expiry |

The relay checks the token, sets `from` itself from the verified username, rejects a duplicate `msg_id` (`UNIQUE` index), stores the row in `messages_v1`, and forwards. It cannot read `ct`.

Bob's client accepts a message only if all checks pass:

1. Decryption with `Box(bob_sk, pinned_pk[from])` succeeds (proves the sender holds alice's private key and the ciphertext was not modified).
2. Inner `from`/`to` equal the relay's `from` and bob's own name; inner `msg_id` equals the outer one.
3. `|now − ts| ≤ 300 s` (clocks on all machines synced by NTP).
4. `ctr > last_ctr[alice]`, then `last_ctr[alice] = ctr` is persisted locally. alice's client keeps a persisted counter per recipient.

Check 4 alone stops replays; check 3 bounds how long a delayed message stays acceptable. Over one WebSocket connection messages arrive in order, so a strict counter does not drop honest messages; a message reordered by a malicious relay is rejected and reported. v1 keeps v0's behavior of not queueing messages for offline users, so the time window does not conflict with delayed delivery.

### 5.5 Files

The proposal calls for files stored "in chunks". v1 design:

1. The client generates a random 32-byte file key and a random 16-byte nonce prefix.
2. The file is split into 64 KiB plaintext chunks. Chunk *i* is encrypted as `SecretBox(file_key).encrypt(flag || chunk, nonce = prefix || u64_be(i))`, where `flag` is 1 for the last chunk and 0 otherwise. Using the index in the nonce means reordered or swapped chunks fail authentication; the final flag detects truncation; data after the final chunk is rejected.
3. Container: `"SCF1" | prefix (16) | chunk_size (u32) | chunk_0 | chunk_1 | ...`. The server stores this as one opaque blob.
4. The filename is encrypted with the same file key into `name_ct`.
5. The file key is wrapped for the owner (and for each share recipient) with `Box(owner_sk, recipient_pk)` into `wrapped_key`. Each wrap is a Box ciphertext, so the recipient also verifies that the key came from the owner.

File protocol v1 (same framing as v0: one JSON line + `\n`, then exactly `size` bytes, now inside TLS):

| Request | Header | Response |
|---|---|---|
| UPLOAD | `{"type":"UPLOAD","token","size","name_ct","wrapped_key"}` + `size` bytes | `{"ok":true,"file_id":"<uuid>"}` |
| DOWNLOAD | `{"type":"DOWNLOAD","token","file_id"}` | `{"ok":true,"size","name_ct","wrapped_key","owner"}` + `size` bytes |
| LIST | `{"type":"LIST","token"}` | `{"ok":true,"files":[{file_id, name_ct, size, owner}]}` (own and shared-to-me only) |
| SHARE | `{"type":"SHARE","token","file_id","recipient","wrapped_key"}` (owner only) | `{"ok":true}` |

PostgreSQL `filedb`:

```sql
CREATE TABLE files_v1 (
  file_id UUID PRIMARY KEY,
  owner VARCHAR(32) NOT NULL,
  name_ct TEXT NOT NULL,
  size BIGINT NOT NULL,
  stored_path TEXT NOT NULL,   -- storage_v1/<file_id>.bin, server-generated
  uploaded_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE file_keys_v1 (     -- doubles as the access-control list
  file_id UUID REFERENCES files_v1(file_id),
  recipient VARCHAR(32) NOT NULL,
  wrapped_key TEXT NOT NULL,
  PRIMARY KEY (file_id, recipient)
);
```

The server authorizes DOWNLOAD only if a `file_keys_v1` row exists for (`file_id`, caller). The server enforces this for availability and to stop A2 from fetching ciphertext; confidentiality does not depend on it, because without a wrapped key the ciphertext is useless.

`chatdb`:

```sql
CREATE TABLE messages_v1 (
  id BIGINT AUTO_INCREMENT PRIMARY KEY,
  msg_id CHAR(32) NOT NULL UNIQUE,
  sender VARCHAR(32) NOT NULL,
  recipient VARCHAR(32) NOT NULL,
  ct MEDIUMTEXT NOT NULL,        -- base64 Box output; never plaintext
  sent_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);
```

### 5.6 Limitations of this E2EE design

- No forward secrecy. Messages are encrypted under long-term X25519 keys. Because `messages_v1` keeps every ciphertext, anyone who later obtains bob's private key (and passphrase) can decrypt his whole history. There is also no post-compromise recovery: a stolen key stays useful until the account gets a new key, and v1 has no key rotation.
- Signal for comparison (out of scope): X3DH lets two users agree on a shared secret asynchronously using signed and one-time prekeys from a server, and the Double Ratchet then derives a new key for every message. Old keys are deleted (forward secrecy) and fresh Diffie-Hellman steps heal the session after a compromise (post-compromise security). Implementing and testing that correctly is beyond a 10-day schedule, so v1 uses long-term Box keys and states the gap.
- TOFU first-contact gap (5.3), no multi-device support (counters assume one device per user), no metadata protection (2.4), and nothing helps if the laptop itself is compromised.

## 6. TLS

### 6.1 Lab CA

- An OpenSSL 3 CA is created on the laptop (`CN=CISC545 Lab CA`, EC P-256, 1-year validity). `ca.key` stays on the laptop and is never copied to a VM or shared. `ca.crt` goes to both VMs, the client, and the attack teammate (who needs it to run the legitimate client, but must not get `ca.key`, otherwise any MITM would trivially succeed).
- Leaf certificates (90 days) with `subjectAltName`:
  - VM1: `IP:192.168.56.11, IP:100.72.63.41, IP:127.0.0.1, DNS:vm1`
  - VM2: `IP:192.168.56.12, IP:100.122.86.85, DNS:vm2`
- Leaf private keys are mode `600`, owned by the service user (`caddy` for the API key, `ryan` for the relay and file service).

### 6.2 Per service

| Service | Server side | Client side |
|---|---|---|
| Cloud API | Caddy on `:8443`, `tls /etc/caddy/lab/vm1.crt /etc/caddy/lab/vm1.key`, `reverse_proxy 127.0.0.1:8081`, TLS 1.2+ (Caddy default). Because clients connect by IP and send no SNI, the Caddyfile sets `default_sni` (checked during implementation). | `requests.post(url, json=..., verify=CA_PATH, timeout=5)` |
| Chat relay | `websockets.serve(handler, "0.0.0.0", 8766, ssl=ctx)` with `ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)`, `ctx.load_cert_chain(...)`, `minimum_version = TLSv1_2` | `websockets.connect("wss://...:8766", ssl=ssl.create_default_context(cafile=CA_PATH))` |
| File service | Accepted sockets wrapped with `ctx.wrap_socket(conn, server_side=True)`, handshake timeout 10 s | `ctx = ssl.create_default_context(cafile=CA_PATH)`; `ctx.wrap_socket(sock, server_hostname=host)` |
| Relay → API, file service → API | — | same `verify=CA_PATH`; relay uses `https://127.0.0.1:8443/whoami`, file service `https://192.168.56.11:8443/whoami` |

Rules: certificate and hostname verification are always on. `verify=False`, `ssl.CERT_NONE` and `check_hostname = False` are banned; the v1 code review includes a grep for them. Client authentication uses tokens, not client certificates (no mutual TLS).

## 7. Running v0 and v1 side by side

Both versions run at the same time on the same VMs so that each attack can be run against v0 and then v1 in one demo.

| Component | Host | v0 | v1 |
|---|---|---|---|
| Cloud API | VM1 | `8080` HTTP (`php -S 0.0.0.0:8080`) | `8443` HTTPS (Caddy) → `127.0.0.1:8081` PHP (loopback only) |
| Chat relay | VM1 | `8765` `ws://` | `8766` `wss://` |
| File service | VM2 | `9000` TCP | `9001` TLS |
| MySQL | VM1 | `3306`, localhost only | same server |
| PostgreSQL | VM2 | `5432`, localhost only | same server |

If `ufw` is active: allow 8443, 8766 and 9001; never open 8081, 3306 or 5432.

Separation:

| Item | v0 | v1 |
|---|---|---|
| Code on VM | `~/cloud-api`, `~/relay`, `~/filesvc` | `~/cloud-api-v1`, `~/relay-v1`, `~/filesvc-v1` |
| Repo | `v0/` | `v1/` |
| MySQL `clouddb` tables | `users`, `tokens` | `users_v1`, `sessions_v1`, `public_keys_v1`, `login_attempts_v1`, `audit_log_v1` |
| MySQL `chatdb` tables | `messages` | `messages_v1` |
| PostgreSQL `filedb` tables | `files` | `files_v1`, `file_keys_v1` |
| DB users | `cloud`, `chat`, `filesvc` | `cloud_v1`, `chat_v1`, `filesvc_v1` (grants only on `_v1` tables) |
| File storage | `~/storage/` | `~/storage_v1/` |
| Client state | `~/.securechat/` | `~/.securechat_v1/` |

v1 services only accept v1 tokens (they verify against the v1 API), and v0 tokens are meaningless to v1. Because v0 is SQL-injectable and shares the database server, the v0 MySQL user `cloud` must be limited to table-level grants on `users` and `tokens` only; otherwise the v0 SQLi demo could also dump `_v1` tables. This changes only MySQL grants, not v0 code, and the v0 attacks still work on the v0 tables. Even if `_v1` tables leaked, they hold only bcrypt hashes and token hashes.

## 8. Decisions to confirm

These defaults were chosen so the design is complete; each needs the student's approval before implementation.

1. Long-term X25519 Box keys, no forward secrecy (Section 5.6). Signal-style X3DH/Double Ratchet is out of scope.
2. Caddy as the HTTPS reverse proxy in front of `php -S`, which moves to loopback port 8081.
3. Access token 15 min, refresh token 7 days (rotated on each use, reuse revokes the session), lock after 5 failed logins per username in 15 min.
4. v1 tables with a `_v1` suffix in the same databases (`clouddb`, `chatdb`, `filedb`), with separate least-privilege DB users for v1 and the v0 users narrowed to v0 tables.

Additional decisions made while writing this document:

5. v1 ports: API 8443, relay 8766, file service 9001 (v0 port + 1 for relay and file service; 8443 as the conventional HTTPS alternate). Endpoint paths unchanged from v0.
6. Tokens stored in the DB only as SHA-256 hashes.
7. Extra limits: 20 failed logins per IP per 15 min, `/register` 5 per IP per hour, `/refresh` 60 per IP per 15 min. Lockout is a sliding window and also applies to non-existent usernames.
8. `/register` returns one generic failure message and is rate-limited; full prevention of enumeration on registration is not attempted.
9. One public key per account, set once (`409` on a second upload), no key rotation in v1.
10. Fingerprint = first 16 bytes of SHA-256(public key) as hex groups; TOFU pinning with hard failure on key change.
11. Local private key and session file encrypted with an Argon2id-derived key from a separate passphrase.
12. Replay protection: per-sender counter + 5-minute timestamp window inside the ciphertext, relay-side duplicate `msg_id` rejection; one device per user; no offline message queue (same as v0).
13. Chat plaintext padded to 256-byte buckets to reduce length leakage.
14. Files: random per-file key, 64 KiB `SecretBox` chunks with index-based nonces and a final-chunk flag, file key wrapped with `Box`, filename encrypted, server-generated UUID ids. Limits: 50 MiB per file, 200 MiB per user, 4 KiB header line, 30 s idle timeout.
15. `SHARE` is part of the design but is the first thing to drop if time runs out; without it, only the owner can download a file.
16. Lab CA key kept only on the laptop; server-authenticated TLS only (no client certificates); TLS 1.2 minimum; the attack teammate receives `ca.crt` but not `ca.key`.
17. Audit log covers cloud API events only; relay and file service log to their own log files.
