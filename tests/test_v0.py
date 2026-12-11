import json
import urllib.error
import urllib.request


PORT = 8080  # Change this after Ryan confirms the API port.
BASE_URL = f"http://100.72.63.41:{PORT}"
USERNAME = "angela_test1"
PASSWORD = "Password123!"
TIMEOUT_SECONDS = 10


def display_response(step, status, body):
    print(f"\n{step}")
    print(f"HTTP status: {status}")
    text = body.decode("utf-8", errors="replace") if body else ""
    print("Response body:")
    print(text if text else "(empty)")


def send_request(step, method, path, payload=None, headers=None):
    data = None
    request_headers = dict(headers or {})
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        request_headers["Content-Type"] = "application/json"

    request = urllib.request.Request(
        BASE_URL + path,
        data=data,
        headers=request_headers,
        method=method,
    )

    try:
        with urllib.request.urlopen(request, timeout=TIMEOUT_SECONDS) as response:
            body = response.read()
            display_response(step, response.status, body)
            return response.status, body
    except urllib.error.HTTPError as error:
        body = error.read()
        display_response(step, error.code, body)
        error.close()
        return error.code, body
    except urllib.error.URLError as error:
        print(f"\n{step}")
        print(f"Network error: {error.reason}")
    except (TimeoutError, OSError, ValueError) as error:
        print(f"\n{step}")
        print(f"Request error: {error}")

    return None, None


def extract_token(body):
    text = body.decode("utf-8", errors="replace").strip()
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError:
        return text or None

    if isinstance(parsed, dict):
        for key in ("token", "access_token"):
            value = parsed.get(key)
            if isinstance(value, str) and value.strip():
                return value.strip()

    return None


def main():
    credentials = {"username": USERNAME, "password": PASSWORD}

    register_status, _ = send_request(
        "1. POST /register",
        "POST",
        "/register",
        payload=credentials,
    )
    if register_status is None:
        print("Stopping because the API could not be reached.")
        return

    login_status, login_body = send_request(
        "2. POST /login",
        "POST",
        "/login",
        payload=credentials,
    )
    if login_status is None:
        print("Stopping because the API could not be reached.")
        return
    if not 200 <= login_status < 300 or login_body is None:
        print("Login did not succeed; skipping GET /whoami.")
        return

    token = extract_token(login_body)
    if not token:
        print("No token found in the login response; skipping GET /whoami.")
        return
    if "\r" in token or "\n" in token:
        print("The login response contained an invalid token value; skipping GET /whoami.")
        return

    print(f"\nExtracted token: {token}")
    send_request(
        "3. GET /whoami",
        "GET",
        "/whoami",
        headers={"Authorization": f"Bearer {token}"},
    )


if __name__ == "__main__":
    main()
