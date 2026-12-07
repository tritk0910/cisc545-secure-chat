<?php

ini_set('display_errors', '0');

header('Content-Type: application/json');
header_remove('X-Powered-By');

const DUMMY_HASH = '$2y$12$Ip0kGibQ21EUcNbXrEKV.eCQv1GwIWiEbnHs0v1Vz5amEiKBKgJr.';

function respond($code, $data) {
    http_response_code($code);
    echo json_encode($data);
    exit;
}

$method = $_SERVER['REQUEST_METHOD'];
$path   = parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH);

$body = json_decode(file_get_contents('php://input'), true);
if (!is_array($body)) {
    $body = [];
}

mysqli_report(MYSQLI_REPORT_OFF);
$db = mysqli_connect('localhost', 'cloud', 'cloudpass', 'clouddb');
if (!$db) {
    respond(500, ['error' => 'Server error']);
}

function register($db, $body) {
    $username = $body['username'] ?? '';
    $password = $body['password'] ?? '';

    if (!is_string($username) || !is_string($password) || $username === '' || $password === '') {
        respond(400, ['error' => 'No username or password']);
    }

    $hash = password_hash($password, PASSWORD_DEFAULT);

    $stmt = mysqli_prepare(
        $db,
        "INSERT INTO users_v1 (username, pw_hash) VALUES (?, ?)"
    );

    mysqli_stmt_bind_param($stmt, "ss", $username, $hash);

    if (!mysqli_stmt_execute($stmt)) {
        if (mysqli_stmt_errno($stmt) == 1062) {
            respond(409, ['error' => 'Username already exists']);
        }

        respond(500, ['error' => 'Server error']);
    }

    respond(200, ['message' => 'Registered successfully', 'username' => $username]);
}

// Returns true if this username or this IP has too many recent failures.
function too_many_failures($db, $username, $ip) {
    $stmt = mysqli_prepare(
        $db,
        "SELECT COUNT(*) AS n
        FROM login_attempts_v1
        WHERE username = ?
          AND success = 0
          AND at > NOW() - INTERVAL 15 MINUTE"
    );

    mysqli_stmt_bind_param($stmt, "s", $username);
    mysqli_stmt_execute($stmt);

    $row = mysqli_fetch_assoc(mysqli_stmt_get_result($stmt));

    if ((int)$row['n'] >= 5) {
        return true;
    }

    $stmt = mysqli_prepare(
        $db,
        "SELECT COUNT(*) AS n
        FROM login_attempts_v1
        WHERE ip = ?
          AND success = 0
          AND at > NOW() - INTERVAL 15 MINUTE"
    );

    mysqli_stmt_bind_param($stmt, "s", $ip);
    mysqli_stmt_execute($stmt);

    $row = mysqli_fetch_assoc(mysqli_stmt_get_result($stmt));

    if ((int)$row['n'] >= 20) {
        return true;
    }

    return false;
}

// Log one login attempt (success = 1 or 0).
function record_attempt($db, $username, $ip, $success) {
    $stmt = mysqli_prepare(
        $db,
        "INSERT INTO login_attempts_v1 (username, ip, success)
        VALUES (?, ?, ?)"
    );

    mysqli_stmt_bind_param($stmt, "ssi", $username, $ip, $success);
    mysqli_stmt_execute($stmt);
}

function login($db, $body) {
    $username = $body['username'] ?? '';
    $password = $body['password'] ?? '';

    if (!is_string($username) || !is_string($password) || $username === '' || $password === '') {
        respond(400, ['error' => 'No username or password']);
    }

    $ip = $_SERVER['REMOTE_ADDR'];

    if (too_many_failures($db, $username, $ip)) {
        respond(429, ['error' => 'Too many attempts, try again later']);
    }

    $stmt = mysqli_prepare(
        $db,
        "SELECT pw_hash FROM users_v1 WHERE username = ?"
    );

    mysqli_stmt_bind_param($stmt, "s", $username);
    mysqli_stmt_execute($stmt);

    $result = mysqli_stmt_get_result($stmt);
    $row = mysqli_fetch_assoc($result);

    $hash = $row ? $row['pw_hash'] : DUMMY_HASH;
    $ok   = password_verify($password, $hash);

    if (!$row || !$ok) {
        record_attempt($db, $username, $ip, 0);
        respond(401, ['error' => 'Incorrect username or password']);
    }

    record_attempt($db, $username, $ip, 1);

    $token = bin2hex(random_bytes(32));

    $token_hash = hash('sha256', $token);

    $stmt = mysqli_prepare(
        $db,
        "INSERT INTO tokens_v1 (token_hash, username, expires_at)
         VALUES (?, ?, NOW() + INTERVAL 15 MINUTE)"
    );

    mysqli_stmt_bind_param($stmt, "ss", $token_hash, $username);

    if (!mysqli_stmt_execute($stmt)) {
        respond(500, ['error' => 'Server error']);
    }

    // client gets the raw token once; the DB only has its hash
    respond(200, ['token' => $token, 'expires_in' => 900]);
}

function whoami($db) {
    $auth  = $_SERVER['HTTP_AUTHORIZATION'] ?? '';
    $token = trim(preg_replace('/^Bearer\s+/i', '', $auth));

    if ($token === '') {
        respond(401, ['error' => 'Missing token']);
    }

    if (!preg_match('/^[0-9a-f]{64}$/', $token)) {
        respond(401, ['error' => 'Invalid token']);
    }

    $token_hash = hash('sha256', $token);

    $stmt = mysqli_prepare(
        $db,
        "SELECT username, expires_at FROM tokens_v1 WHERE token_hash = ? AND expires_at > NOW()"
    );

    mysqli_stmt_bind_param($stmt, "s", $token_hash);
    mysqli_stmt_execute($stmt);

    $result = mysqli_stmt_get_result($stmt);
    $row = mysqli_fetch_assoc($result);

    if (!$row) {
        respond(401, ['error' => 'Invalid token']);
    }

    respond(200, ['username' => $row['username'], 'expires_at' => $row['expires_at']]);
}

switch ($path) {
    case '/register':
        if ($method !== 'POST') respond(405, ['error' => 'Only accept POST']);
        register($db, $body);
        break;

    case '/login':
        if ($method !== 'POST') respond(405, ['error' => 'Only accept POST']);
        login($db, $body);
        break;

    case '/whoami':
        if ($method !== 'GET') respond(405, ['error' => 'Only accept GET']);
        whoami($db);
        break;

    default:
        respond(404, ['error' => 'Invalid endpoint']);
}