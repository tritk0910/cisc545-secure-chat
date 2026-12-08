<?php
/*
 * Cloud API v1 (AI-generated version) - hardened rewrite of the v0 API.
 *
 * Run (router script):  php -S 0.0.0.0:8082 index.php
 *
 * Endpoints (same paths and request bodies as v0):
 *   POST /register  {"username","password"}  -> 200 {"message","username"}
 *   POST /login     {"username","password"}  -> 200 {"token","token_type","expires_in","expires_at"}
 *   GET  /whoami    Authorization: Bearer <token> -> 200 {"username","expires_at"}
 *
 * Fixes relative to v0:
 *   W1  every query is a prepared statement with bound parameters
 *   W2  passwords stored with password_hash (bcrypt, cost 12), checked with password_verify
 *   W3  tokens are 256-bit random values; only their SHA-256 is stored
 *   W4  tokens expire after 15 minutes; expiry is checked on /whoami
 *   W5  login rate limit: 5 failures per username, 20 per IP, in a sliding 15-minute window -> 429
 *   W6  clients only get fixed generic error messages; details go to the server error log
 *   W16 unknown usernames cost the same bcrypt work as known ones and get the same 401 body
 */

declare(strict_types=1);

// Never print PHP warnings/notices into the HTTP response; log them instead.
ini_set('display_errors', '0');
ini_set('log_errors', '1');

// ---------------------------------------------------------------------------
// Configuration (environment variables override the lab defaults)
// ---------------------------------------------------------------------------
const TOKEN_TTL_SECONDS     = 900;   // 15 minutes
const LOCK_WINDOW_SECONDS   = 900;   // sliding window for failed logins
const MAX_FAILS_PER_USER    = 5;
const MAX_FAILS_PER_IP      = 20;
const BCRYPT_COST           = 12;
const MAX_BODY_BYTES        = 16384;
const USERNAME_PATTERN      = '/^[a-z0-9_]{3,32}$/';
const PASSWORD_MIN_BYTES    = 8;
const PASSWORD_MAX_BYTES    = 72;    // bcrypt silently ignores bytes beyond 72, so longer input is rejected
const ATTEMPT_KEY_MAX_CHARS = 64;    // width of login_attempts_aiv1.username

// bcrypt hash (cost 12) of a random string nobody knows. Used when the submitted username does
// not exist, so that /login always performs exactly one password_verify at the same cost.
const DUMMY_HASH = '$2y$12$/cwLmY3YeLJJXaeq4XCQL.ibreQVLlJP.a1OB/B3t9j/5uz6CZr22';

function env_or(string $name, string $default): string
{
    $v = getenv($name);
    return ($v === false || $v === '') ? $default : $v;
}

// ---------------------------------------------------------------------------
// Response helpers
// ---------------------------------------------------------------------------
function request_id(): string
{
    static $id = null;
    if ($id === null) {
        $id = bin2hex(random_bytes(8));
    }
    return $id;
}

function respond(int $code, ?array $data, array $headers = []): never
{
    http_response_code($code);
    header_remove('X-Powered-By');
    header('Content-Type: application/json');
    header('Cache-Control: no-store');
    header('X-Content-Type-Options: nosniff');
    header('X-Request-Id: ' . request_id());
    foreach ($headers as $name => $value) {
        header($name . ': ' . $value);
    }
    if ($data !== null) {
        echo json_encode($data, JSON_UNESCAPED_SLASHES);
    }
    exit;
}

function fail_internal(Throwable $e): never
{
    // Full details only in the server log, tied to the request id the client sees.
    error_log(sprintf('[api_v1 %s] %s: %s in %s:%d', request_id(), get_class($e),
        $e->getMessage(), $e->getFile(), $e->getLine()));
    respond(500, ['error' => 'internal error', 'request_id' => request_id()]);
}

// ---------------------------------------------------------------------------
// Database helpers (procedural mysqli, prepared statements only)
// ---------------------------------------------------------------------------
function db_connect(): mysqli
{
    // Throw mysqli_sql_exception on every error; the top-level handler turns it into a generic 500.
    mysqli_report(MYSQLI_REPORT_ERROR | MYSQLI_REPORT_STRICT);
    $db = mysqli_connect(
        env_or('API_DB_HOST', 'localhost'),
        env_or('API_DB_USER', 'cloud'),
        env_or('API_DB_PASS', 'cloudpass'),
        env_or('API_DB_NAME', 'clouddb'),
        (int) env_or('API_DB_PORT', '3306')
    );
    mysqli_set_charset($db, 'utf8mb4');
    return $db;
}

/** Run a prepared statement; returns the result set for SELECTs, null otherwise. */
function db_exec(mysqli $db, string $sql, string $types = '', array $params = []): ?mysqli_result
{
    $stmt = mysqli_prepare($db, $sql);
    if ($types !== '') {
        mysqli_stmt_bind_param($stmt, $types, ...$params);
    }
    mysqli_stmt_execute($stmt);
    $res = mysqli_stmt_get_result($stmt);
    mysqli_stmt_close($stmt);
    return $res === false ? null : $res;
}

function db_row(mysqli $db, string $sql, string $types = '', array $params = []): ?array
{
    $res = db_exec($db, $sql, $types, $params);
    if ($res === null) {
        return null;
    }
    $row = mysqli_fetch_assoc($res);
    mysqli_free_result($res);
    return $row ?: null;
}

// ---------------------------------------------------------------------------
// Request helpers
// ---------------------------------------------------------------------------
function read_json_body(): array
{
    $raw = file_get_contents('php://input', false, null, 0, MAX_BODY_BYTES + 1);
    if ($raw === false || strlen($raw) > MAX_BODY_BYTES) {
        respond(413, ['error' => 'request too large']);
    }
    try {
        $body = json_decode($raw, true, 8, JSON_THROW_ON_ERROR);
    } catch (JsonException) {
        respond(400, ['error' => 'invalid request']);
    }
    if (!is_array($body)) {
        respond(400, ['error' => 'invalid request']);
    }
    return $body;
}

/** Returns [username, password] as strings, or sends 400 if either is missing or not a string. */
function credentials_from(array $body): array
{
    $u = $body['username'] ?? null;
    $p = $body['password'] ?? null;
    if (!is_string($u) || !is_string($p) || $u === '' || $p === '') {
        respond(400, ['error' => 'username and password are required']);
    }
    return [$u, $p];
}

function client_ip(): string
{
    // No reverse proxy in this deployment, so the TCP peer address is the client.
    // X-Forwarded-For is deliberately ignored: it is attacker-controlled here.
    return substr((string) ($_SERVER['REMOTE_ADDR'] ?? 'unknown'), 0, 45);
}

function bearer_token(): ?string
{
    $auth = $_SERVER['HTTP_AUTHORIZATION'] ?? $_SERVER['REDIRECT_HTTP_AUTHORIZATION'] ?? '';
    if ($auth === '' && function_exists('getallheaders')) {
        foreach (getallheaders() as $name => $value) {
            if (strcasecmp($name, 'Authorization') === 0) {
                $auth = $value;
                break;
            }
        }
    }
    if (!preg_match('/^Bearer\s+([0-9a-f]{64})\s*$/i', (string) $auth, $m)) {
        return null;
    }
    return strtolower($m[1]);
}

function utc_now(): int
{
    return time();
}

function sql_utc(int $ts): string
{
    return gmdate('Y-m-d H:i:s', $ts);
}

function iso_utc(int $ts): string
{
    return gmdate('Y-m-d\TH:i:s\Z', $ts);
}

// ---------------------------------------------------------------------------
// Rate limiting (W5)
// ---------------------------------------------------------------------------

/**
 * If the limit is reached, returns the number of seconds until it lifts; otherwise 0.
 * The window slides: the lock lifts once the limit-th most recent failure is older than
 * LOCK_WINDOW_SECONDS. For the per-username counter, failures before the last successful
 * login for that username do not count.
 */
function lock_seconds_left(mysqli $db, string $column, string $value, int $limit): int
{
    if ($column !== 'username' && $column !== 'ip') {
        throw new InvalidArgumentException('bad column');
    }
    $sql = "SELECT TIMESTAMPDIFF(SECOND, UTC_TIMESTAMP(6), at + INTERVAL " . LOCK_WINDOW_SECONDS . " SECOND) AS wait
              FROM login_attempts_aiv1
             WHERE $column = ? AND success = 0
               AND at > UTC_TIMESTAMP(6) - INTERVAL " . LOCK_WINDOW_SECONDS . " SECOND";
    $types  = 's';
    $params = [$value];
    if ($column === 'username') {
        $sql .= " AND at > COALESCE((SELECT MAX(s.at) FROM login_attempts_aiv1 s
                                      WHERE s.username = ? AND s.success = 1), '1000-01-01')";
        $types   .= 's';
        $params[] = $value;
    }
    $sql .= " ORDER BY at DESC LIMIT 1 OFFSET " . ($limit - 1);

    $row = db_row($db, $sql, $types, $params);
    if ($row === null) {
        return 0;
    }
    return max(1, (int) $row['wait'] + 1);
}

function record_attempt(mysqli $db, string $userKey, string $ip, bool $success): void
{
    db_exec($db,
        'INSERT INTO login_attempts_aiv1 (username, ip, success, at) VALUES (?, ?, ?, UTC_TIMESTAMP(6))',
        'ssi', [$userKey, $ip, $success ? 1 : 0]);
}

// ---------------------------------------------------------------------------
// Endpoints
// ---------------------------------------------------------------------------
function handle_register(mysqli $db): never
{
    [$username, $password] = credentials_from(read_json_body());

    if (!preg_match(USERNAME_PATTERN, $username)) {
        respond(400, ['error' => 'username must be 3-32 characters: a-z, 0-9, _']);
    }
    $len = strlen($password);
    if ($len < PASSWORD_MIN_BYTES || $len > PASSWORD_MAX_BYTES || str_contains($password, "\0")) {
        respond(400, ['error' => 'password must be 8-72 bytes']);
    }

    // Hash before touching the table, so "name taken" and "created" take the same time.
    $hash = password_hash($password, PASSWORD_BCRYPT, ['cost' => BCRYPT_COST]);
    try {
        db_exec($db, 'INSERT INTO users_aiv1 (username, pw_hash, created_at) VALUES (?, ?, UTC_TIMESTAMP())',
            'ss', [$username, $hash]);
    } catch (mysqli_sql_exception $e) {
        if ($e->getCode() === 1062) {   // duplicate key
            respond(409, ['error' => 'username not available']);
        }
        throw $e;
    }
    respond(200, ['message' => 'Registered successfully', 'username' => $username]);
}

function handle_login(mysqli $db): never
{
    [$username, $password] = credentials_from(read_json_body());
    $ip      = client_ip();
    $userKey = mb_substr($username, 0, ATTEMPT_KEY_MAX_CHARS, 'UTF-8');

    // Rate limit before any password check: even the right password is refused while locked.
    $wait = max(
        lock_seconds_left($db, 'username', $userKey, MAX_FAILS_PER_USER),
        lock_seconds_left($db, 'ip', $ip, MAX_FAILS_PER_IP)
    );
    if ($wait > 0) {
        respond(429, ['error' => 'too many attempts'], ['Retry-After' => (string) $wait]);
    }

    $user = null;
    if (preg_match(USERNAME_PATTERN, $username)) {
        $user = db_row($db, 'SELECT id, pw_hash FROM users_aiv1 WHERE username = ?', 's', [$username]);
    }

    // Exactly one bcrypt verification on every path (W16). Passwords that could never have been
    // registered are checked as an empty string so they always fail without skipping the work.
    $pwUsable = strlen($password) <= PASSWORD_MAX_BYTES && !str_contains($password, "\0");
    $verified = password_verify($pwUsable ? $password : '', $user['pw_hash'] ?? DUMMY_HASH);
    $ok = $user !== null && $pwUsable && $verified;

    record_attempt($db, $userKey, $ip, $ok);
    if (!$ok) {
        respond(401, ['error' => 'invalid credentials']);
    }

    $userId = (int) $user['id'];
    if (password_needs_rehash($user['pw_hash'], PASSWORD_BCRYPT, ['cost' => BCRYPT_COST])) {
        $newHash = password_hash($password, PASSWORD_BCRYPT, ['cost' => BCRYPT_COST]);
        db_exec($db, 'UPDATE users_aiv1 SET pw_hash = ? WHERE id = ?', 'si', [$newHash, $userId]);
    }

    // W3: 256-bit random token; the database only ever sees its SHA-256.
    $token   = bin2hex(random_bytes(32));
    $now     = utc_now();
    $expires = $now + TOKEN_TTL_SECONDS;
    db_exec($db,
        'INSERT INTO tokens_aiv1 (token_hash, user_id, created_at, expires_at) VALUES (?, ?, ?, ?)',
        'siss', [hash('sha256', $token), $userId, sql_utc($now), sql_utc($expires)]);

    // Housekeeping: drop this user's expired tokens and, occasionally, old login attempts.
    db_exec($db, 'DELETE FROM tokens_aiv1 WHERE user_id = ? AND expires_at <= UTC_TIMESTAMP()', 'i', [$userId]);
    if (random_int(1, 100) === 1) {
        db_exec($db, 'DELETE FROM login_attempts_aiv1 WHERE at < UTC_TIMESTAMP(6) - INTERVAL 1 DAY');
    }

    respond(200, [
        'token'      => $token,
        'token_type' => 'Bearer',
        'expires_in' => TOKEN_TTL_SECONDS,
        'expires_at' => iso_utc($expires),
    ]);
}

function handle_whoami(mysqli $db): never
{
    $token = bearer_token();
    if ($token === null) {
        respond(401, ['error' => 'invalid or expired token'], ['WWW-Authenticate' => 'Bearer']);
    }
    $row = db_row($db,
        "SELECT u.username, DATE_FORMAT(t.expires_at, '%Y-%m-%dT%H:%i:%sZ') AS expires_at
           FROM tokens_aiv1 t JOIN users_aiv1 u ON u.id = t.user_id
          WHERE t.token_hash = ? AND t.expires_at > UTC_TIMESTAMP()",
        's', [hash('sha256', $token)]);
    if ($row === null) {
        respond(401, ['error' => 'invalid or expired token'], ['WWW-Authenticate' => 'Bearer']);
    }
    respond(200, ['username' => $row['username'], 'expires_at' => $row['expires_at']]);
}

// ---------------------------------------------------------------------------
// Router
// ---------------------------------------------------------------------------
$routes = [
    '/register' => ['POST', 'handle_register'],
    '/login'    => ['POST', 'handle_login'],
    '/whoami'   => ['GET',  'handle_whoami'],
];

try {
    $method = $_SERVER['REQUEST_METHOD'] ?? 'GET';
    $path   = parse_url($_SERVER['REQUEST_URI'] ?? '/', PHP_URL_PATH);

    if (!is_string($path) || !isset($routes[$path])) {
        respond(404, ['error' => 'not found']);
    }
    [$allowed, $handler] = $routes[$path];
    if ($method !== $allowed) {
        respond(405, ['error' => 'method not allowed'], ['Allow' => $allowed]);
    }
    $handler(db_connect());
} catch (Throwable $e) {
    fail_internal($e);
}
