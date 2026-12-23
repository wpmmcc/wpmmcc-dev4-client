#!/usr/bin/env python3
"""Run the Owner command bus against two disposable loopback services."""

import argparse
from contextlib import ExitStack, contextmanager
import http.client
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import tempfile
import time


def call(port, path, token=None, body=None, method="POST", headers=None):
    headers = dict(headers or {})
    if token:
        headers["Authorization"] = f"Bearer {token}"
    if body is not None:
        headers["Content-Type"] = "application/json"
        body = json.dumps(body)
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=15)
    try:
        conn.request(method, "/v1/" + path, body, headers)
        resp = conn.getresponse()
        if resp.status != 200:
            raise RuntimeError(f"{method} {path}: HTTP {resp.status}")
        return json.load(resp)
    finally:
        conn.close()


@contextmanager
def serve(binary, root, prefix, port=0, **options):
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", port))
        port = sock.getsockname()[1]
    env = {"HOME": str(root), "PATH": os.defpath, **options,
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


def register(port, name):
    token = call(port, "auth/register", body={
        "email": f"{name}@example.com", "password": secrets.token_urlsafe(24) + "A1!",
    })["access_token"]
    code = call(port, "auth/request-email-verify", token)["verify_token"]
    if not call(port, "auth/verify-email", body={"token": code})["email_verified"]:
        raise RuntimeError("Email verification failed")
    return token


def setup(stack, root, cloud_bin, channel_bin, portal_port=0):
    cloud = stack.enter_context(serve(
        cloud_bin, root, "CLOUD", portal_port, WPMMCC_EXPOSE_DEV_TOKENS="1",
        WPMMCC_ALLOW_MOCK_CHECKOUT_FALLBACK="1",
    ))
    public_key = call(cloud, "meta/template-public-key?kind=official", method="GET")
    owner = register(cloud, "buyer")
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
            "BUYER": owner, "MEMBER": register(cloud, "member")}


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
