#!/usr/bin/env python3
"""Run the Owner command bus against two disposable loopback services."""

import argparse
import base64
from contextlib import ExitStack, contextmanager
import hashlib
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import tempfile
import threading
import time
from urllib.parse import parse_qs, urlencode, urlsplit, urlunsplit


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _pick_free_port(port: int = 0) -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", port))
        return sock.getsockname()[1]


def call_raw(port, path, token=None, body=None, method="POST", headers=None):
    headers = dict(headers or {})
    if token:
        headers["Authorization"] = f"Bearer {token}"
    if body is not None:
        headers["Content-Type"] = "application/json"
        body = json.dumps(body)
    req_path = path if path.startswith("/") else "/v1/" + path
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=15)
    try:
        conn.request(method, req_path, body, headers)
        resp = conn.getresponse()
        raw = resp.read()
        resp_headers = {k.lower(): v for k, v in resp.getheaders()}
        return resp.status, resp_headers, raw
    finally:
        conn.close()


def call(port, path, token=None, body=None, method="POST", headers=None):
    status, _, raw = call_raw(port, path, token=token, body=body, method=method, headers=headers)
    if status != 200:
        detail = raw.decode("utf-8", errors="replace")[:300]
        raise RuntimeError(f"{method} {path}: HTTP {status} ({detail})")
    return json.loads(raw)


class _MockGoogleOAuth:
    def __init__(self, server, client_id, client_secret):
        self.server = server
        self.port = server.server_address[1]
        self.base_url = f"http://127.0.0.1:{self.port}"
        self.client_id = client_id
        self.client_secret = client_secret
        self._lock = threading.Lock()
        self._user = {"sub": "google-sub-default", "email": "default@example.com", "name": "default"}
        self._codes = {}
        self._tokens = {}

    def set_user(self, sub, email, name):
        with self._lock:
            self._user = {"sub": sub, "email": email, "name": name}


@contextmanager
def mock_google_oauth():
    client_id = "smoke-google-client-id"
    client_secret = "smoke-google-client-secret"
    holder = {}

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            return

        def _send_json(self, status, payload):
            raw = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self):
            mock = holder["mock"]
            parsed = urlsplit(self.path)
            if parsed.path == "/google/auth":
                q = {k: v[0] for k, v in parse_qs(parsed.query).items() if v}
                if q.get("client_id") != mock.client_id or q.get("response_type") != "code":
                    return self._send_json(400, {"error": "invalid_request"})
                if q.get("code_challenge_method") != "S256" or not q.get("code_challenge"):
                    return self._send_json(400, {"error": "invalid_pkce"})
                redirect_uri = q.get("redirect_uri", "")
                state = q.get("state", "")
                code = "mock_g_" + secrets.token_hex(12)
                with mock._lock:
                    mock._codes[code] = {
                        "user": dict(mock._user),
                        "nonce": q.get("nonce", ""),
                        "code_challenge": q["code_challenge"],
                        "redirect_uri": redirect_uri,
                        "client_id": q["client_id"],
                    }
                r = urlsplit(redirect_uri)
                existing_q = parse_qs(r.query, keep_blank_values=True)
                existing_q["code"] = [code]
                existing_q["state"] = [state]
                loc = urlunsplit((r.scheme, r.netloc, r.path, urlencode(existing_q, doseq=True), ""))
                self.send_response(302)
                self.send_header("Location", loc)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return

            if parsed.path == "/google/userinfo":
                auth = self.headers.get("Authorization", "")
                token = auth[7:].strip() if auth.startswith("Bearer ") else ""
                with mock._lock:
                    user = mock._tokens.get(token)
                if not user:
                    return self._send_json(401, {"error": "invalid_token"})
                return self._send_json(200, {
                    "sub": user["sub"],
                    "email": user["email"],
                    "email_verified": True,
                    "name": user["name"],
                })

            self._send_json(404, {"error": "not_found"})

        def do_POST(self):
            mock = holder["mock"]
            parsed = urlsplit(self.path)
            if parsed.path != "/google/token":
                return self._send_json(404, {"error": "not_found"})
            length = int(self.headers.get("Content-Length", "0"))
            form = {k: v[0] for k, v in parse_qs(self.rfile.read(length).decode("utf-8")).items() if v}
            if (form.get("grant_type") != "authorization_code"
                    or form.get("client_id") != mock.client_id
                    or form.get("client_secret") != mock.client_secret):
                return self._send_json(400, {"error": "invalid_client"})
            with mock._lock:
                rec = mock._codes.pop(form.get("code", ""), None)
            if not rec or form.get("redirect_uri") != rec["redirect_uri"]:
                return self._send_json(400, {"error": "invalid_grant"})
            verifier = form.get("code_verifier", "")
            computed = _b64url(hashlib.sha256(verifier.encode("ascii")).digest())
            if computed != rec["code_challenge"]:
                return self._send_json(400, {"error": "invalid_grant_pkce"})
            access_token = "mock_gat_" + secrets.token_hex(16)
            user = rec["user"]
            with mock._lock:
                mock._tokens[access_token] = user
            now = int(time.time())
            jwt_hdr = _b64url(json.dumps({"alg": "HS256", "typ": "JWT"}).encode("utf-8"))
            jwt_payload = _b64url(json.dumps({
                "iss": "https://accounts.google.com",
                "sub": user["sub"],
                "aud": rec["client_id"],
                "nonce": rec["nonce"],
                "email": user["email"],
                "email_verified": True,
                "iat": now,
                "exp": now + 3600,
            }).encode("utf-8"))
            id_token = f"{jwt_hdr}.{jwt_payload}.{_b64url(b'mock-google-sig')}"
            return self._send_json(200, {
                "access_token": access_token,
                "token_type": "Bearer",
                "expires_in": 3600,
                "id_token": id_token,
            })

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    mock = _MockGoogleOAuth(server, client_id, client_secret)
    holder["mock"] = mock
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield mock
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


@contextmanager
def serve(binary, root, prefix, port=0, **options):
    port = _pick_free_port(port)
    env = {"HOME": str(root), "PATH": os.defpath,
           "NO_PROXY": "127.0.0.1", "no_proxy": "127.0.0.1", **options,
           f"WPMMCC_{prefix}_LISTEN": f"127.0.0.1:{port}",
           f"WPMMCC_{prefix}_DATA_DIR": str(root / prefix)}
    with subprocess.Popen([binary.resolve(strict=True)], cwd=root, env=env,
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) as proc:
        try:
            for _ in range(150):
                if proc.poll() is not None:
                    raise RuntimeError(f"{prefix} exited during startup")
                try:
                    with socket.create_connection(("127.0.0.1", port), timeout=1):
                        break
                except OSError:
                    time.sleep(0.1)
            else:
                raise TimeoutError(prefix)
            yield port
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()


def assert_register_retired(port):
    status, _, raw = call_raw(port, "auth/register", body={
        "email": "retired@example.com", "password": secrets.token_urlsafe(24) + "A1!",
    })
    if status != 410:
        detail = raw.decode("utf-8", errors="replace")[:300]
        raise RuntimeError(f"Expected POST /v1/auth/register to return 410 Gone, got HTTP {status} ({detail})")


def oauth_login(cloud_port, mock_oauth, name):
    email = f"{name}@example.com"
    mock_oauth.set_user(sub=f"google-sub-{name}", email=email, name=name)
    return_to = f"http://127.0.0.1:{cloud_port}/"
    device_id = f"smoke-{name}"
    started = call(cloud_port, "auth/oauth/google/start", body={
        "return_to": return_to,
        "device_id": device_id,
    })
    auth_url = urlsplit(started["authorize_url"])
    auth_path = auth_url.path + (f"?{auth_url.query}" if auth_url.query else "")
    status, headers, raw = call_raw(auth_url.port, auth_path, method="GET")
    if status != 302 or "location" not in headers:
        raise RuntimeError(f"Mock authorize failed: HTTP {status} ({raw!r})")

    cb_url = urlsplit(headers["location"])
    cb_path = cb_url.path + (f"?{cb_url.query}" if cb_url.query else "")
    status, headers, raw = call_raw(cloud_port, cb_path, method="GET")
    if status != 302 or "location" not in headers:
        raise RuntimeError(f"OAuth callback failed: HTTP {status} ({raw!r})")

    final_q = parse_qs(urlsplit(headers["location"]).query)
    if "oauth_error" in final_q:
        raise RuntimeError(f"OAuth callback redirected with error: {final_q}")
    portal_codes = final_q.get("oauth_code")
    if not portal_codes or not portal_codes[0]:
        raise RuntimeError(f"OAuth callback missing oauth_code: {headers['location']}")

    exchanged = call(cloud_port, "auth/oauth/exchange", body={
        "code": portal_codes[0],
        "device_id": device_id,
    })
    if exchanged.get("email") != email or not exchanged.get("email_verified"):
        raise RuntimeError(f"Unexpected OAuth exchange result: {exchanged}")
    return exchanged["access_token"]


def setup(stack, root, cloud_bin, channel_bin, portal_port=0):
    mock_oauth = stack.enter_context(mock_google_oauth())
    cloud_port = _pick_free_port(portal_port)
    portal_origin = f"http://127.0.0.1:{cloud_port}"
    cloud = stack.enter_context(serve(
        cloud_bin, root, "CLOUD", cloud_port,
        WPMMCC_EXPOSE_DEV_TOKENS="1",
        WPMMCC_ALLOW_MOCK_CHECKOUT_FALLBACK="1",
        WPMMCC_OAUTH_GOOGLE_CLIENT_ID=mock_oauth.client_id,
        WPMMCC_OAUTH_GOOGLE_CLIENT_SECRET=mock_oauth.client_secret,
        WPMMCC_OAUTH_GOOGLE_AUTH_URL=f"{mock_oauth.base_url}/google/auth",
        WPMMCC_OAUTH_GOOGLE_TOKEN_URL=f"{mock_oauth.base_url}/google/token",
        WPMMCC_OAUTH_GOOGLE_USERINFO_URL=f"{mock_oauth.base_url}/google/userinfo",
        WPMMCC_OAUTH_CALLBACK_BASE_URL=portal_origin,
        WPMMCC_PUBLIC_PORTAL_URL=portal_origin + "/",
        WPMMCC_OAUTH_ALLOWED_RETURN_ORIGINS=portal_origin,
    ))
    assert_register_retired(cloud)
    public_key = call(cloud, "meta/template-public-key?kind=official", method="GET")
    owner = oauth_login(cloud, mock_oauth, "buyer")
    instance = "oinst_" + secrets.token_hex(6)
    base = "fade/org-instances/"
    order = call(cloud, base + "checkout", owner, {
        "provider": "sandbox", "org_instance_id": instance,
    })["order_id"]
    license = call(cloud, base + f"orders/{order}/settle", owner, {
        "notification_id": order,
    })["signed_license"]
    bootstrap = secrets.token_hex(32)
    password = secrets.token_urlsafe(24) + "A1!"
    channel = stack.enter_context(serve(
        channel_bin, root, "CHANNEL", WPMMCC_CHANNEL_INSTANCE_ID=instance,
        WPMMCC_CHANNEL_LICENSE_PUBKEY_B64=public_key["public_key_b64"],
        WPMMCC_CHANNEL_BOOTSTRAP_TOKEN=bootstrap,
        WPMMCC_CHANNEL_LICENSE_ORIGIN=f"http://127.0.0.1:{cloud}",
    ))
    name = "开源协作频道"
    profile = {"name": name, "summary": "一起开发、测试和分享开源工具。",
               "category": "open-community", "tags": ["Rust", "MCP"],
               "pricing": "free", "homepage_url": f"http://127.0.0.1:{channel}"}
    saved = call(cloud, f"channels/managed/{instance}/profile", owner, {
        "expected_revision": 0, "is_public": True, "profile": profile,
    }, method="PUT")
    info = call(channel, "channel/bootstrap", body={
        "organization_name": name, "first_admin_login": "admin",
        "first_admin_password": password, "first_admin_display_name": "频道管理员",
        "signed_license": license,
    }, headers={"x-org-bootstrap-token": bootstrap})
    call(cloud, base + "activate", owner, {
        "org_instance_id": instance, "license_id": license["payload"]["license_id"],
        "org_public_key_b64": info["org_public_key_b64"],
        "activation_signature_b64": info["activation_signature_b64"],
    })
    admin = call(channel, "channel/auth/login", body={
        "login_handle": "admin", "password": password,
    })["access_token"]
    call(channel, "channel/public-profile/refresh", admin)
    if call(channel, "org/info", method="GET")["org_instance_id"] != instance:
        raise RuntimeError("Legacy route returned a different instance")
    return {"PORTAL": str(cloud), "CHANNEL": str(channel), "ROOT": str(root),
            "ID": saved["instance"]["channel"]["channel_id"], "PASSWORD": password,
            "BUYER": owner, "MEMBER": oauth_login(cloud, mock_oauth, "member")}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--portal", type=Path, required=True)
    parser.add_argument("--channel", type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
        fixture = setup(stack, Path(tmp), args.portal, args.channel)
        env = {key: value for key, value in os.environ.items() if not key.startswith("WPMMCC_")}
        env.update({"WPMMCC_SMOKE_" + key: value for key, value in fixture.items()})
        env.update(WPMMCC_SECRET_BACKEND="file", WPMMCC_VAULT_PASSPHRASE=secrets.token_hex(24),
                   NO_PROXY="127.0.0.1", no_proxy="127.0.0.1")
        subprocess.run(["cargo", "test", "--locked", "-p", "wpmmcc-core-bus",
                        "--test", "channel_smoke", "--", "--ignored"],
                       env=env, cwd=Path(__file__).resolve().parents[1], check=True)


if __name__ == "__main__":
    main()
