<?php
header('Content-Type: application/json');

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
    respond(500, ['error' => 'Cannot connect to DB: ' . mysqli_connect_error()]);
}

function register($db, $body) {
    $username = $body['username'] ?? '';
    $password = $body['password'] ?? '';

    if ($username === '' || $password === '') {
        respond(400, ['error' => 'No username or password']);
    }

    $sql = "INSERT INTO users (username, password) VALUES ('$username', '$password')";
    $ok  = mysqli_query($db, $sql);

    if (!$ok) {
        if (mysqli_errno($db) == 1062) {
            respond(409, ['error' => 'Existed username']);
        }
        respond(500, ['error' => mysqli_error($db)]);
    }

    respond(200, ['message' => 'Registered successfully', 'username' => $username]);
}

function login($db, $body) {
    $username = $body['username'] ?? '';
    $password = $body['password'] ?? '';

    if ($username === '' || $password === '') {
        respond(400, ['error' => 'No username or password']);
    }

    $sql    = "SELECT username FROM users WHERE username = '$username' AND password = '$password'";
    $result = mysqli_query($db, $sql);

    if (!$result) {
        respond(500, ['error' => mysqli_error($db)]);
    }

    $row = mysqli_fetch_assoc($result);
    if (!$row) {
        respond(401, ['error' => 'Incorrect username or password']);
    }

    $user  = $row['username'];
    $token = $user . '_' . time();

    $sql = "INSERT IGNORE INTO tokens (token, username) VALUES ('$token', '$user')";
    if (!mysqli_query($db, $sql)) {
        respond(500, ['error' => mysqli_error($db)]);
    }

    respond(200, ['token' => $token]);
}

function whoami($db) {
    $auth  = $_SERVER['HTTP_AUTHORIZATION'] ?? '';
    $token = trim(preg_replace('/^Bearer\s+/i', '', $auth));

    if ($token === '') {
        respond(401, ['error' => 'Missing token']);
    }

    $sql    = "SELECT username FROM tokens WHERE token = '$token'";
    $result = mysqli_query($db, $sql);

    if (!$result) {
        respond(500, ['error' => mysqli_error($db)]);
    }

    $row = mysqli_fetch_assoc($result);
    if (!$row) {
        respond(401, ['error' => 'Invalid token']);
    }

    respond(200, ['username' => $row['username']]);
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
