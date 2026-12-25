#!/usr/bin/env python3
"""
End-to-end verification suite for ARCH-18 Remote Deployment & Agent Secret Broker:
  1. Target + Vault Credential Registration via Desktop UI Bridge (zero plaintext in files/CLI/brief)
  2. Agent CLI `remote plan propose` (L1) -> un-ticketed `remote plan apply` (blocked) -> L3 ticket approve -> apply
  3. L0 `remote probe` against live Mock 1Panel v2 (MD5 1Panel-Token signature verification)
  4. Staging Timed Lease via Human UI (`remote_staging_lease_grant`) -> un-ticketed Agent deploy + redacted logs
  5. Strict Production isolation (lease rejected on production; un-ticketed CLI blocked; BT whitelist classification)
  6. Lease revocation immediately restores fail-closed L3 block
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from validation_attestation_fixture import isolated_fixture_env, local_docker_host, stop_fixture_owners

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
from mock_fault_modes import FaultConfig, apply_before_handle  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
SECRET_1PANEL = "MOCK_1PANEL_API_KEY_E2E_987"
SECRET_BAOTA = "MOCK_BAOTA_API_KEY_E2E_654"
NO_PROXY_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def log(msg: str) -> None:
    print(msg, flush=True)


def http_json(
    url: str,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    json_body: Any = None,
) -> tuple[int, dict[str, Any]]:
    data = None if json_body is None else json.dumps(json_body).encode("utf-8")
    req_hdrs = {"Accept": "application/json"}
    if data is not None:
        req_hdrs["Content-Type"] = "application/json"
    if headers:
        req_hdrs.update(headers)
    req = urllib.request.Request(url, data=data, method=method, headers=req_hdrs)
    try:
        with NO_PROXY_OPENER.open(req, timeout=20) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            return resp.status, (json.loads(raw) if raw.strip() else {})
    except urllib.error.HTTPError as err:
        raw = err.read().decode("utf-8", errors="replace")
        try:
            body = json.loads(raw) if raw.strip() else {}
        except json.JSONDecodeError:
            body = {"raw": raw}
        return err.code, body


class LocalDockerNode:
    COMPOSE = (
        "services:\n  web:\n    image: nginx:1.27-alpine\n"
        "    pull_policy: never\n    network_mode: none\n"
    )

    @staticmethod
    def _compose_basic(image: str) -> str:
        return (
            f"services:\n  web:\n    image: {image}\n"
            "    pull_policy: never\n    network_mode: none\n"
        )

    @staticmethod
    def _compose_versioned(image: str, version: str, unhealthy: bool = False) -> str:
        health_line = "      wpmmcc.b05.health: fail\n" if unhealthy else ""
        return (
            f"services:\n  web:\n    image: {image}\n"
            "    pull_policy: never\n    network_mode: none\n"
            f"    labels:\n      wpmmcc.b05.version: {version}\n{health_line}"
            "    volumes:\n      - app_data:/var/lib/wpmmcc-data\n"
            "volumes:\n  app_data:\n"
        )

    @staticmethod
    def _compose_v3_bad_exec(image: str) -> str:
        return (
            f"services:\n  web:\n    image: {image}\n"
            "    pull_policy: never\n    network_mode: none\n"
            '    entrypoint: ["/bin/sh", "-c", "sleep 0.1; exit 1"]\n'
            "    labels:\n      wpmmcc.b05.version: v3.0.0-bad\n"
            "      wpmmcc.b05.health: fail\n"
            "    volumes:\n      - app_data:/var/lib/wpmmcc-data\n"
            "volumes:\n  app_data:\n"
        )

    def __init__(self, home: Path) -> None:
        self.home = home
        self.run_prefix = "wpmmcc-broker-" + secrets.token_hex(6)
        self.env = isolated_fixture_env(home)
        self.env["DOCKER_HOST"] = local_docker_host()
        if not self.env["DOCKER_HOST"].startswith(("unix:///", "npipe:////./pipe/")):
            raise RuntimeError("Docker socket must be local")
        self.image = self._pick_local_nginx_image()
        self.COMPOSE = self._compose_basic(self.image)
        self.COMPOSE_V1 = self._compose_versioned(self.image, "v1.0.0")
        self.COMPOSE_V2 = self._compose_versioned(self.image, "v2.0.0")
        self.COMPOSE_V3_BAD = self._compose_versioned(self.image, "v3.0.0-bad", unhealthy=True)
        self._recipes: dict[str, tuple[str, str, bool]] = {
            "basic": (self.COMPOSE, self.COMPOSE, False),
            "v1.0.0": (self.COMPOSE_V1, self.COMPOSE_V1, False),
            "v2.0.0": (self.COMPOSE_V2, self.COMPOSE_V2, False),
            "v3.0.0-bad": (self.COMPOSE_V3_BAD, self._compose_v3_bad_exec(self.image), True),
        }
        self._stacks: dict[str, dict[str, Any]] = {}
        self._stack_seq = 0
        self.started = False

    def _pick_local_nginx_image(self) -> str:
        for candidate in ("nginx:1.27-alpine", "nginx:alpine"):
            proc = subprocess.run(
                ["docker", "image", "inspect", candidate],
                cwd=self.home, env=self.env, capture_output=True, text=True, timeout=10,
            )
            if proc.returncode == 0:
                return candidate
        return "nginx:1.27-alpine"

    def compose_v1(self) -> str:
        return self.COMPOSE_V1

    def compose_v2(self) -> str:
        return self.COMPOSE_V2

    def compose_v3_bad(self) -> str:
        return self.COMPOSE_V3_BAD

    def docker(self, *args: str, stdin: str = "") -> str:
        return subprocess.run(
            ["docker", *args], cwd=self.home, env=self.env, input=stdin,
            capture_output=True, text=True, timeout=20, check=True,
        ).stdout.strip()

    def _compose_for_project(self, project: str, yaml_doc: str, *args: str) -> None:
        self.docker("compose", "-p", project, "-f", "-", *args, stdin=yaml_doc)

    def _resolve_stack(self, stack_name: str | None) -> dict[str, Any]:
        if stack_name is None:
            if not self._stacks:
                raise AssertionError("No Docker stack deployed yet")
            return next(iter(self._stacks.values()))
        if stack_name not in self._stacks:
            raise AssertionError(f"Unknown Docker stack: {stack_name}")
        return self._stacks[stack_name]

    def deploy(self, raw: bytes) -> None:
        body = json.loads(raw)
        name = body.get("name") if isinstance(body, dict) else None
        if not isinstance(name, str) or not re.fullmatch(r"wpmmcc-[a-z0-9-]{1,64}", name):
            raise ValueError("Unexpected stack name")
        # Never pass arbitrary panel requests or their environment to the Docker daemon.
        if body.get("from") != "edit" or body.get("env"):
            raise ValueError("Expected edit-mode preset recipe with empty env only")
        file_content = body.get("file")
        if not isinstance(file_content, str):
            raise ValueError("Missing compose file content")
        slug = name.removeprefix("wpmmcc-")
        matched_key: str | None = None
        exec_yaml: str | None = None
        expect_exit = False
        for key, (client_yaml, run_yaml, is_unhealthy) in self._recipes.items():
            expected = f"name: {slug}\n{client_yaml}"
            if file_content.strip() == expected.strip():
                matched_key = key
                exec_yaml = run_yaml
                expect_exit = is_unhealthy
                break
        if matched_key is None or exec_yaml is None:
            raise ValueError("Expected one of the preset isolated nginx recipes only")

        entry = self._stacks.get(name)
        if entry is None:
            self._stack_seq += 1
            entry = {
                "stack_name": name,
                "project": f"{self.run_prefix}-{self._stack_seq}",
                "recipe_key": matched_key,
                "exec_yaml": exec_yaml,
            }
            self._stacks[name] = entry
        else:
            entry["recipe_key"] = matched_key
            entry["exec_yaml"] = exec_yaml

        self.started = True
        self._compose_for_project(
            entry["project"], exec_yaml, "up", "-d", "--no-build", "--pull", "never"
        )
        if expect_exit:
            deadline = time.monotonic() + 5.0
            while time.monotonic() < deadline:
                ids = self.containers(name)
                if len(ids) == 1:
                    running = self.docker("inspect", "--format", "{{.State.Running}}", ids[0])
                    if running != "true":
                        break
                time.sleep(0.05)

    def containers(self, stack_name: str | None = None) -> list[str]:
        if stack_name is not None:
            entry = self._stacks.get(stack_name)
            if entry is None:
                return []
            projects = [entry["project"]]
        else:
            projects = [e["project"] for e in self._stacks.values()]
        found: list[str] = []
        for proj in projects:
            out = self.docker(
                "ps", "-aq", "--no-trunc", "--filter",
                f"label=com.docker.compose.project={proj}",
            )
            found.extend(line for line in out.splitlines() if line.strip())
        return found

    def volumes(self, stack_name: str | None = None) -> list[str]:
        if stack_name is not None:
            entry = self._stacks.get(stack_name)
            if entry is None:
                return []
            projects = [entry["project"]]
        else:
            projects = [e["project"] for e in self._stacks.values()]
        found: list[str] = []
        for proj in projects:
            out = self.docker(
                "volume", "ls", "-q", "--filter",
                f"label=com.docker.compose.project={proj}",
            )
            found.extend(line for line in out.splitlines() if line.strip())
        return found

    def _probe_container_http(self, container_id: str, timeout_secs: float = 5.0) -> bool:
        deadline = time.monotonic() + timeout_secs
        while True:
            try:
                page = self.docker("exec", container_id, "wget", "-qO-", "http://127.0.0.1/")
                return "Welcome to nginx!" in page
            except subprocess.CalledProcessError:
                if time.monotonic() >= deadline:
                    return False
                time.sleep(0.1)

    def inspect_stack(self, stack_name: str) -> dict[str, Any] | None:
        if stack_name not in self._stacks:
            return None
        ids = self.containers(stack_name)
        if not ids:
            return {
                "name": stack_name,
                "status": "stopped",
                "healthy": False,
                "containerNumber": 0,
                "runningCount": 0,
                "containers": [],
            }
        containers_info: list[dict[str, Any]] = []
        running_count = 0
        all_healthy = True
        for cid in ids:
            raw_info = self.docker(
                "inspect",
                "--format",
                "{{.State.Running}}|{{.State.Status}}|{{.State.ExitCode}}|{{.Config.Image}}|{{.HostConfig.NetworkMode}}",
                cid,
            )
            running_s, state_s, exit_code_s, img, net_mode = raw_info.split("|", 4)
            if img != self.image or net_mode != "none":
                all_healthy = False
                containers_info.append({
                    "name": cid[:12],
                    "state": state_s,
                    "status": f"unexpected image/net ({img}/{net_mode})",
                    "healthy": False,
                })
                continue
            if running_s != "true":
                all_healthy = False
                containers_info.append({
                    "name": cid[:12],
                    "state": state_s,
                    "status": f"Exited ({exit_code_s})",
                    "healthy": False,
                })
                continue
            running_count += 1
            http_ok = self._probe_container_http(cid, timeout_secs=5.0)
            if not http_ok:
                all_healthy = False
            containers_info.append({
                "name": cid[:12],
                "state": "running",
                "status": "Up (healthy)" if http_ok else "Up (unhealthy)",
                "healthy": http_ok,
            })
        stack_ok = all_healthy and running_count == len(ids) and len(ids) > 0
        return {
            "name": stack_name,
            "status": "running" if stack_ok else "unhealthy",
            "healthy": stack_ok,
            "containerNumber": len(ids),
            "runningCount": running_count,
            "containers": containers_info,
        }

    def verify_web(self, stack_name: str | None = None) -> str:
        entry = self._resolve_stack(stack_name)
        ids = self.containers(entry["stack_name"])
        assert len(ids) == 1, f"Expected one Docker service for {entry['stack_name']}, got {ids}"
        info = self.docker(
            "inspect", "--format",
            "{{.State.Running}} {{.Config.Image}} {{.HostConfig.NetworkMode}}", ids[0],
        )
        assert info == f"true {self.image} none", f"Unexpected web service state: {info}"
        assert self._probe_container_http(ids[0], timeout_secs=5.0), (
            "No nginx response inside the isolated node"
        )
        return ids[0]

    def stack_version_label(self, stack_name: str) -> str:
        ids = self.containers(stack_name)
        assert len(ids) == 1, f"Expected 1 container for {stack_name}, got {ids}"
        return self.docker(
            "inspect", "--format", '{{index .Config.Labels "wpmmcc.b05.version"}}', ids[0]
        )

    def write_volume_marker(self, stack_name: str, filename: str, content: str) -> None:
        if not re.fullmatch(r"[A-Za-z0-9._-]{1,64}", filename):
            raise ValueError("Invalid marker filename")
        ids = self.containers(stack_name)
        assert len(ids) == 1, f"Expected 1 container for {stack_name}"
        self.docker(
            "exec", "-i", ids[0], "sh", "-c",
            f"cat > /var/lib/wpmmcc-data/{filename}",
            stdin=content,
        )

    def read_volume_marker(self, stack_name: str, filename: str) -> str:
        if not re.fullmatch(r"[A-Za-z0-9._-]{1,64}", filename):
            raise ValueError("Invalid marker filename")
        ids = self.containers(stack_name)
        assert len(ids) == 1, f"Expected 1 container for {stack_name}"
        return self.docker("exec", ids[0], "cat", f"/var/lib/wpmmcc-data/{filename}")

    def cleanup_stack(self, stack_name: str) -> None:
        entry = self._stacks.get(stack_name)
        if entry is None:
            return
        self._compose_for_project(
            entry["project"], entry["exec_yaml"], "down", "-v", "--remove-orphans", "--timeout", "2"
        )
        assert not self.containers(stack_name), f"Docker containers remain for {stack_name}"
        assert not self.volumes(stack_name), f"Docker named volumes remain for {stack_name}"
        del self._stacks[stack_name]

    def cleanup(self) -> None:
        if not self.started:
            return
        errors: list[Exception] = []
        for stack_name in list(self._stacks.keys()):
            try:
                self.cleanup_stack(stack_name)
            except Exception as exc:
                errors.append(exc)
        if errors:
            raise errors[0]
        leftover_c = self.docker("ps", "-aq", "--filter", f"name={self.run_prefix}")
        assert not leftover_c, f"Leftover Docker containers detected: {leftover_c}"
        leftover_v = self.docker("volume", "ls", "-q", "--filter", f"name={self.run_prefix}")
        assert not leftover_v, f"Leftover Docker volumes detected: {leftover_v}"


class MockPanelState:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.node: LocalDockerNode | None = None
        self.stacks: dict[str, dict[str, Any]] = {}
        self.onepanel_deploys = 0
        self.onepanel_probes = 0
        self.onepanel_health_checks = 0
        self.baota_probes = 0


def start_mock_panel_server(state: MockPanelState) -> tuple[ThreadingHTTPServer, int]:
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: Any) -> None:
            return

        def _send_json(self, code: int, obj: Any) -> None:
            body = json.dumps(obj).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _apply_fault_switch(self) -> bool:
            """Q02: WPMMCC_MOCK_FAULT short-circuit before panel auth/business logic."""
            cfg = FaultConfig.from_env()
            if not cfg.modes and cfg.delay_ms <= 0:
                return False
            action = apply_before_handle(cfg)
            if action.short_circuit is None:
                return False
            code, body, headers = action.short_circuit
            self.send_response(code)
            for k, v in headers.items():
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            if body and self.command != "HEAD":
                self.wfile.write(body)
            return True

        def _verify_1panel(self) -> bool:
            tok = self.headers.get("1Panel-Token", "")
            ts = self.headers.get("1Panel-Timestamp", "")
            expected = hashlib.md5(f"1panel{SECRET_1PANEL}{ts}".encode("utf-8")).hexdigest()
            return bool(tok and ts and tok == expected)

        def do_GET(self) -> None:
            if self._apply_fault_switch():
                return
            if self.path == "/api/v2/dashboard/base/os":
                if not self._verify_1panel():
                    self._send_json(401, {"error": "invalid 1Panel-Token"})
                    return
                with state.lock:
                    state.onepanel_probes += 1
                self._send_json(200, {"data": {"version": "v2.0.99-e2e"}})
                return
            self._send_json(404, {"error": f"Unhandled GET {self.path}"})

        def do_POST(self) -> None:
            if self._apply_fault_switch():
                return
            length = int(self.headers.get("Content-Length", "0") or "0")
            raw = self.rfile.read(length) if length > 0 else b"{}"
            if self.path == "/api/v2/containers/compose":
                if not self._verify_1panel():
                    self._send_json(401, {"error": "invalid 1Panel-Token"})
                    return
                try:
                    parsed = json.loads(raw.decode("utf-8", errors="replace"))
                except json.JSONDecodeError:
                    self._send_json(400, {"error": "invalid JSON"})
                    return
                stack_name = parsed.get("name", "") if isinstance(parsed, dict) else ""
                with state.lock:
                    state.onepanel_deploys += 1
                    if state.node:
                        try:
                            state.node.deploy(raw)
                        except ValueError:
                            self._send_json(400, {"error": "Unexpected Docker fixture"})
                            return
                        except (OSError, subprocess.SubprocessError):
                            self._send_json(500, {"error": "Local Docker deployment failed"})
                            return
                    if stack_name:
                        state.stacks[stack_name] = {
                            "name": stack_name,
                            "file": parsed.get("file", "") if isinstance(parsed, dict) else "",
                        }
                self._send_json(200, {"code": 200, "data": {"status": "running"}})
                return
            if self.path in ("/api/v2/containers/compose/search", "/api/v2/containers/compose/inspect"):
                if not self._verify_1panel():
                    self._send_json(401, {"error": "invalid 1Panel-Token"})
                    return
                try:
                    parsed = json.loads(raw.decode("utf-8", errors="replace"))
                except json.JSONDecodeError:
                    parsed = {}
                stack_name = ""
                if isinstance(parsed, dict):
                    stack_name = str(parsed.get("name") or parsed.get("info") or "")
                with state.lock:
                    state.onepanel_health_checks += 1
                    if state.node:
                        item = state.node.inspect_stack(stack_name)
                    elif stack_name in state.stacks:
                        item = {
                            "name": stack_name,
                            "status": "running",
                            "healthy": True,
                            "containerNumber": 1,
                            "runningCount": 1,
                            "containers": [
                                {
                                    "name": f"{stack_name}-web-1",
                                    "state": "running",
                                    "status": "Up 2 seconds (healthy)",
                                    "healthy": True,
                                }
                            ],
                        }
                    else:
                        item = None
                if self.path == "/api/v2/containers/compose/search":
                    items = [item] if item is not None else []
                    self._send_json(200, {"code": 200, "data": {"total": len(items), "items": items}})
                elif item is None:
                    self._send_json(
                        200,
                        {
                            "code": 200,
                            "data": {
                                "name": stack_name,
                                "status": "not_found",
                                "healthy": False,
                                "containerNumber": 0,
                                "runningCount": 0,
                            },
                        },
                    )
                else:
                    self._send_json(200, {"code": 200, "data": item})
                return
            if self.path in ("/api/v2/containers/compose/logs", "/api/v2/containers/logs"):
                if not self._verify_1panel():
                    self._send_json(401, {"error": "invalid 1Panel-Token"})
                    return
                self._send_json(
                    200,
                    {
                        "data": f"boot ok\nWARNING debug auth={SECRET_1PANEL}\nlistening :8080\n"
                    },
                )
                return
            if self.path.startswith("/system?action=GetSystemTotal"):
                with state.lock:
                    state.baota_probes += 1
                self._send_json(403, {"status": False, "msg": "当前出口 IP 不在白名单"})
                return
            self._send_json(404, {"error": f"Unhandled POST {self.path}", "len": len(raw)})

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = int(srv.server_address[1])
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, port


class BrokerE2E:
    def __init__(self, target_dir: Path, keep_temp: bool = False) -> None:
        self.target_dir = target_dir
        self.keep_temp = keep_temp
        self.tmp_root = Path(tempfile.mkdtemp(prefix="wpmmcc-remote-broker-e2e-"))
        self.home_dir = self.tmp_root / "home"
        self.home_dir.mkdir(parents=True, exist_ok=True)
        self.cli_bin = target_dir / "wpmmcc-dev"
        self.desktop_bin = target_dir / "wpmmcc-desktop"
        self.profile = "remote-e2e"
        self.ui_token = secrets.token_hex(24)
        self.vault_passphrase = secrets.token_hex(24)
        self.ui_proc: subprocess.Popen[bytes] | None = None
        self.ui_addr = ""
        self.panel_srv: ThreadingHTTPServer | None = None
        self.panel_state = MockPanelState()
        self.panel_port = 0
        self.passed = 0

    def _pass(self, label: str) -> None:
        self.passed += 1
        log(f"  [PASS #{self.passed:02d}] {label}")

    def _env(self) -> dict[str, str]:
        env = isolated_fixture_env(self.home_dir)
        env["WPMMCC_VAULT_PASSPHRASE"] = self.vault_passphrase
        return env

    def _run_cli(
        self,
        args: list[str],
        project_dir: Path | None = None,
        ui_ticket: str | None = None,
        expect_ok: bool = True,
    ) -> dict[str, Any]:
        cmd = [str(self.cli_bin), "--json", "--profile", self.profile]
        if project_dir is not None:
            cmd.extend(["--project-dir", str(project_dir)])
        if ui_ticket:
            cmd.extend(["--ui-ticket", ui_ticket])
        cmd.extend(args)
        proc = subprocess.run(
            cmd,
            env=self._env(),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=45,
        )
        parsed: dict[str, Any] | None = None
        for line in reversed(proc.stdout.splitlines()):
            s = line.strip()
            if s.startswith("{") and s.endswith("}"):
                parsed = json.loads(s)
                break
        if parsed is None:
            raise AssertionError(
                f"Non-JSON CLI output (rc={proc.returncode}): {proc.stdout}\nERR: {proc.stderr}"
            )
        if expect_ok and (proc.returncode != 0 or not parsed.get("ok")):
            raise AssertionError(f"Expected ok=true for {args}: {parsed}\nSTDERR: {proc.stderr}")
        if not expect_ok and (proc.returncode == 0 and parsed.get("ok")):
            raise AssertionError(f"Expected failure for {args}, got success: {parsed}")
        return parsed

    def _ui_dispatch(self, project_dir: Path | None, request: dict[str, Any]) -> dict[str, Any]:
        st, body = http_json(
            f"http://{self.ui_addr}/api/ui/dispatch",
            method="POST",
            headers={"X-Wpmmcc-Ui-Token": self.ui_token},
            json_body={
                "project_dir": str(project_dir) if project_dir is not None else None,
                "request": request,
            },
        )
        if st != 200 or not body.get("ok"):
            raise AssertionError(f"UI dispatch failed (HTTP {st}) for {request}: {body}")
        return body

    def _ui_dispatch_raw(self, project_dir: Path | None, request: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        return http_json(
            f"http://{self.ui_addr}/api/ui/dispatch",
            method="POST",
            headers={"X-Wpmmcc-Ui-Token": self.ui_token},
            json_body={
                "project_dir": str(project_dir) if project_dir is not None else None,
                "request": request,
            },
        )

    def _ui_approve_l3(self, req_id: str) -> str:
        st, body = http_json(
            f"http://{self.ui_addr}/api/ui/approve-l3-request",
            method="POST",
            headers={"X-Wpmmcc-Ui-Token": self.ui_token},
            json_body={"request_id": req_id, "ttl_secs": 90},
        )
        if st != 200 or not body.get("ok") or not body.get("ticket"):
            raise AssertionError(f"L3 approve failed (HTTP {st}): {body}")
        return str(body["ticket"])

    def start(self, docker_node: bool = False) -> None:
        for b in (self.cli_bin, self.desktop_bin):
            if not b.is_file():
                raise FileNotFoundError(f"Missing binary: {b} (run `cargo build --bins`)")

        if docker_node:
            self.panel_state.node = LocalDockerNode(self.home_dir)
        self.panel_srv, self.panel_port = start_mock_panel_server(self.panel_state)
        env = self._env()
        env["WPMMCC_UI_BRIDGE_TOKEN"] = self.ui_token
        self.ui_proc = subprocess.Popen(
            [str(self.desktop_bin), "--profile", self.profile, "--ui-bridge", "127.0.0.1:0"],
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        assert self.ui_proc.stdout is not None
        banner = self.ui_proc.stdout.readline().decode("utf-8", errors="replace").strip()
        info = json.loads(banner)
        assert info.get("ok") and info.get("listen_addr"), f"Bad UI bridge banner: {info}"
        self.ui_addr = str(info["listen_addr"])
        for s in (self.ui_proc.stdout, self.ui_proc.stderr):
            if s is not None:
                threading.Thread(target=lambda st=s: st.read(), daemon=True).start()
        log(f"[setup] mock panel=127.0.0.1:{self.panel_port}, ui_bridge={self.ui_addr}")

    def run(self) -> None:
        node = self.panel_state.node
        proj = self.tmp_root / "demo-proj"
        self._run_cli(["init", "--dir", str(proj), "--name", "Remote E2E Demo", "--profile", "web"])
        (proj / "deploy").mkdir(parents=True, exist_ok=True)
        (proj / "deploy" / "docker-compose.yml").write_text(
            node.COMPOSE if node else "services:\n  web:\n    image: nginx:1.27-alpine\n    ports:\n      - \"8080:80\"\n",
            encoding="utf-8",
        )
        (proj / "index.html").write_text("<h1>Remote E2E</h1>\n", encoding="utf-8")
        self._pass("Project initialized cleanly")

        panel_base = f"http://127.0.0.1:{self.panel_port}"
        # 1. Human UI registers staging (1Panel) & production (Baota) with Vault secrets
        self._ui_dispatch(
            None,
            {
                "command": "remote_target_upsert",
                "params": {
                    "target_id": "stg-1panel",
                    "display_name": "Staging 1Panel",
                    "env_tier": "staging",
                    "connection_kind": "panel_1panel_v2",
                    "host": "127.0.0.1",
                    "mesh_ip": "100.64.0.11",
                    "port": self.panel_port,
                    "os": "linux",
                    "arch": "amd64",
                    "panel_api_base": panel_base,
                    "panel_tls_insecure": True,
                    "panel_api_token": SECRET_1PANEL,
                },
            },
        )
        self._ui_dispatch(
            None,
            {
                "command": "remote_target_upsert",
                "params": {
                    "target_id": "prd-baota",
                    "display_name": "Prod Baota",
                    "env_tier": "production",
                    "connection_kind": "panel_bt_aapanel",
                    "host": "127.0.0.1",
                    "port": self.panel_port,
                    "os": "linux",
                    "arch": "amd64",
                    "panel_api_base": panel_base,
                    "panel_tls_insecure": True,
                    "panel_api_token": SECRET_BAOTA,
                },
            },
        )

        # Verify zero plaintext leaks in target list or remote-targets.json
        listed = self._run_cli(["remote", "target", "list"])
        assert len(listed["data"]["targets"]) == 2, f"Expected 2 targets: {listed}"
        listed_raw = json.dumps(listed)
        assert SECRET_1PANEL not in listed_raw and SECRET_BAOTA not in listed_raw
        targets_json = (self.home_dir / f".wpmmcc-dev-{self.profile}" / "remote-targets.json").read_text(
            encoding="utf-8"
        )
        assert SECRET_1PANEL not in targets_json and SECRET_BAOTA not in targets_json
        self._pass("Vault stores target API tokens cleanly with zero plaintext leakage on disk or CLI")

        # 2. Agent CLI proposes L1 plan edit -> L3 approval ticket -> apply
        prop = self._run_cli(
            [
                "remote",
                "plan",
                "propose",
                "--expected-revision",
                "1",
                "--summary",
                "Bind web service to stg-1panel for E2E",
                "--plan-profile",
                "stg",
                "--env-tier",
                "staging",
                "--strategy",
                "panel_connector",
                "--service-id",
                "web",
                "--target-id",
                "stg-1panel",
                "--runtime-mode",
                "panel_managed",
            ],
            project_dir=proj,
        )
        prop_id = prop["data"]["proposal_id"]

        denied = self._run_cli(
            ["remote", "plan", "apply", "--proposal-id", prop_id, "--expected-revision", "1", "--activate-profile", "stg"],
            project_dir=proj,
            expect_ok=False,
        )
        assert denied["error"]["code"] == "AUTH_HUMAN_APPROVAL_REQUIRED"
        m = re.search(r"l3req_[0-9a-f]{32}", denied["error"]["message"] + " " + denied["error"]["hint"])
        assert m is not None, f"Missing l3req ID in {denied}"
        tkt = self._ui_approve_l3(m.group(0))
        applied = self._run_cli(
            ["remote", "plan", "apply", "--proposal-id", prop_id, "--expected-revision", "1", "--activate-profile", "stg"],
            project_dir=proj,
            ui_ticket=tkt,
        )
        assert applied["data"]["revision"] == 2
        self._pass("Agent L1 proposal queued -> human L3 ticket approved -> plan applied atomically")

        # 3. L0 probe via 1Panel MD5 signed auth
        probe = self._run_cli(["remote", "probe", "--plan-profile", "stg"], project_dir=proj)
        assert probe["data"]["healthy"] is True and self.panel_state.onepanel_probes >= 1
        assert probe["data"]["nodes"][0]["panel_version"] == "v2.0.99-e2e"
        self._pass("L0 remote probe authenticated via 1Panel MD5 signature & returned version")

        # 4. Un-leased CLI deploy must block; UI grants Staging Lease -> Agent deploys & reads redacted logs
        dep_denied = self._run_cli(["remote", "deploy", "--plan-profile", "stg"], project_dir=proj, expect_ok=False)
        assert dep_denied["error"]["code"] == "AUTH_HUMAN_APPROVAL_REQUIRED"
        assert self.panel_state.onepanel_deploys == 0
        if node:
            assert not node.containers(), "Deployment ran without a staging lease"

        self._ui_dispatch(
            proj,
            {"command": "remote_staging_lease_grant", "params": {"profile_name": "stg", "ttl_minutes": 60}},
        )
        brief = self._run_cli(["brief"], project_dir=proj)
        assert brief["data"]["remote_deploy_summary"]["has_active_staging_lease"] is True

        dep_ok = self._run_cli(["remote", "deploy", "--plan-profile", "stg", "--version", "1.0.0"], project_dir=proj)
        assert dep_ok["data"]["ok"] is True and self.panel_state.onepanel_deploys == 1
        if node:
            container = node.verify_web()
            self._pass("Local Docker node serves the staged web application with no external network")
        logs_res = self._run_cli(["remote", "logs", "--plan-profile", "stg", "--service-id", "web"], project_dir=proj)
        logs_raw = json.dumps(logs_res)
        assert SECRET_1PANEL not in logs_raw and "***REDACTED***" in logs_raw
        self._pass("Staging timed lease allows Agent CLI deploy & redacts secrets from remote logs")

        # 5. Production isolation & BT whitelist error classification
        self._ui_dispatch(
            proj,
            {
                "command": "remote_plan_apply",
                "params": {
                    "expected_revision": 2,
                    "plan_profile": {
                        "profile_name": "prd",
                        "env_tier": "production",
                        "strategy": "panel_connector",
                        "domain": "prd.example.com",
                        "bindings": [
                            {
                                "service_id": "web",
                                "target_id": "prd-baota",
                                "runtime_mode": "panel_managed",
                                "expose_policy": "public_tls",
                            }
                        ],
                    },
                },
            },
        )
        st_prd_lease, body_prd_lease = self._ui_dispatch_raw(
            proj,
            {"command": "remote_staging_lease_grant", "params": {"profile_name": "prd", "ttl_minutes": 30}},
        )
        assert st_prd_lease != 200 or not body_prd_lease.get("ok"), "Production lease grant MUST reject"

        prd_dep_denied = self._run_cli(["remote", "deploy", "--plan-profile", "prd"], project_dir=proj, expect_ok=False)
        assert prd_dep_denied["error"]["code"] == "AUTH_HUMAN_APPROVAL_REQUIRED"

        bt_probe = self._run_cli(["remote", "probe", "--plan-profile", "prd"], project_dir=proj)
        assert bt_probe["data"]["healthy"] is False
        assert bt_probe["data"]["nodes"][0]["error_code"] == "PANEL_IP_WHITELIST_BLOCKED", f"got={bt_probe}"
        self._pass("Production rejects staging lease, blocks CLI deploys, & classifies BT IP whitelist")

        # 6. Revoke staging lease -> immediate block
        self._ui_dispatch(proj, {"command": "remote_staging_lease_revoke", "params": {"lease_id": None}})
        post_revoke = self._run_cli(["remote", "deploy", "--plan-profile", "stg"], project_dir=proj, expect_ok=False)
        assert post_revoke["error"]["code"] == "AUTH_HUMAN_APPROVAL_REQUIRED"
        assert self.panel_state.onepanel_deploys == 1
        if node:
            assert node.verify_web() == container, "Revocation unexpectedly replaced the web service"
        self._pass("Revoking staging lease immediately restores L3 fail-closed block")

        if node:
            self._run_b05_docker_lifecycle(node, panel_base)

    @staticmethod
    def _snapshot_tree(root: Path) -> dict[str, str]:
        snap: dict[str, str] = {}
        for p in sorted(root.rglob("*")):
            if p.is_file():
                rel = p.relative_to(root).as_posix()
                snap[rel] = hashlib.sha256(p.read_bytes()).hexdigest()
        return snap

    @staticmethod
    def _stack_name_from_manifest(project_dir: Path, version: str) -> str:
        clean_ver = version.lstrip("v")
        manifest_path = project_dir / "releases" / f"v{clean_ver}" / "release-manifest.json"
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        slug = manifest["deploy_slug"]
        return f"wpmmcc-{slug}"

    def _run_b05_docker_lifecycle(self, node: LocalDockerNode, panel_base: str) -> None:
        # Register a second staging 1Panel target for instance B & swapped-target lease verification
        self._ui_dispatch(
            None,
            {
                "command": "remote_target_upsert",
                "params": {
                    "target_id": "stg-1panel-b",
                    "display_name": "Staging 1Panel B",
                    "env_tier": "staging",
                    "connection_kind": "panel_1panel_v2",
                    "host": "127.0.0.1",
                    "mesh_ip": "100.64.0.12",
                    "port": self.panel_port,
                    "os": "linux",
                    "arch": "amd64",
                    "panel_api_base": panel_base,
                    "panel_tls_insecure": True,
                    "panel_api_token": SECRET_1PANEL,
                },
            },
        )

        proj_a = self.tmp_root / "b05-inst-a"
        proj_b = self.tmp_root / "b05-inst-b"
        proj_c = self.tmp_root / "b05-ctrl-c"
        for pdir, pname in (
            (proj_a, "B05 Instance A"),
            (proj_b, "B05 Instance B"),
            (proj_c, "B05 Control C"),
        ):
            self._run_cli(["init", "--dir", str(pdir), "--name", pname, "--profile", "web"])
            (pdir / "index.html").write_text(f"<h1>{pname}</h1>\n", encoding="utf-8")

        for pdir in (proj_a, proj_b):
            (pdir / "deploy").mkdir(parents=True, exist_ok=True)
            (pdir / "deploy" / "docker-compose.yml").write_text(
                node.compose_v1(), encoding="utf-8"
            )

        ctrl_c_before = self._snapshot_tree(proj_c)

        # Configure staging plans & leases for Instance A (stg-1panel) and Instance B (stg-1panel-b)
        plan_a = self._ui_dispatch(
            proj_a,
            {
                "command": "remote_plan_apply",
                "params": {
                    "expected_revision": 1,
                    "activate_profile": "stg-a",
                    "plan_profile": {
                        "profile_name": "stg-a",
                        "env_tier": "staging",
                        "strategy": "panel_connector",
                        "bindings": [
                            {
                                "service_id": "web",
                                "target_id": "stg-1panel",
                                "runtime_mode": "panel_managed",
                                "panel_driver": "panel_1panel_v2",
                                "expose_policy": "public_tls",
                            }
                        ],
                    },
                },
            },
        )
        assert plan_a["data"]["revision"] == 2
        plan_b = self._ui_dispatch(
            proj_b,
            {
                "command": "remote_plan_apply",
                "params": {
                    "expected_revision": 1,
                    "activate_profile": "stg-b",
                    "plan_profile": {
                        "profile_name": "stg-b",
                        "env_tier": "staging",
                        "strategy": "panel_connector",
                        "bindings": [
                            {
                                "service_id": "web",
                                "target_id": "stg-1panel-b",
                                "runtime_mode": "panel_managed",
                                "panel_driver": "panel_1panel_v2",
                                "expose_policy": "public_tls",
                            }
                        ],
                    },
                },
            },
        )
        assert plan_b["data"]["revision"] == 2

        self._ui_dispatch(
            proj_a,
            {"command": "remote_staging_lease_grant", "params": {"profile_name": "stg-a", "ttl_minutes": 60}},
        )
        self._ui_dispatch(
            proj_b,
            {"command": "remote_staging_lease_grant", "params": {"profile_name": "stg-b", "ttl_minutes": 60}},
        )

        # B05-1: Deploy v1.0.0 on BOTH Instance A and Instance B & write persistent volume markers
        dep_a_v1 = self._run_cli(
            ["remote", "deploy", "--plan-profile", "stg-a", "--version", "1.0.0"],
            project_dir=proj_a,
        )
        assert dep_a_v1["data"]["ok"] is True
        rel_a_v1 = dep_a_v1["data"]["release_id"]
        assert rel_a_v1.startswith("v1.0.0-")

        dep_b_v1 = self._run_cli(
            ["remote", "deploy", "--plan-profile", "stg-b", "--version", "1.0.0"],
            project_dir=proj_b,
        )
        assert dep_b_v1["data"]["ok"] is True
        rel_b_v1 = dep_b_v1["data"]["release_id"]
        assert rel_b_v1.startswith("v1.0.0-")

        stack_a = self._stack_name_from_manifest(proj_a, "1.0.0")
        stack_b = self._stack_name_from_manifest(proj_b, "1.0.0")
        assert stack_a != stack_b

        cid_a_v1 = node.verify_web(stack_a)
        cid_b_v1 = node.verify_web(stack_b)
        assert cid_a_v1 != cid_b_v1
        assert node.stack_version_label(stack_a) == "v1.0.0"
        assert node.stack_version_label(stack_b) == "v1.0.0"
        vols_a = node.volumes(stack_a)
        vols_b = node.volumes(stack_b)
        assert len(vols_a) == 1 and len(vols_b) == 1 and vols_a != vols_b

        marker_a = f"inst-a-persist-{secrets.token_hex(6)}"
        marker_b = f"inst-b-persist-{secrets.token_hex(6)}"
        node.write_volume_marker(stack_a, "marker.txt", marker_a)
        node.write_volume_marker(stack_b, "marker.txt", marker_b)
        assert node.read_volume_marker(stack_a, "marker.txt") == marker_a
        assert node.read_volume_marker(stack_b, "marker.txt") == marker_b
        self._pass("B05: Two independent Docker instances (A & B) deployed with isolated named volumes & markers")

        # B05-2: Upgrade Instance A v1.0.0 -> v2.0.0; verify marker survival & Instance B untouched
        (proj_a / "deploy" / "docker-compose.yml").write_text(
            node.compose_v2(), encoding="utf-8"
        )
        dep_a_v2 = self._run_cli(
            ["remote", "deploy", "--plan-profile", "stg-a", "--version", "2.0.0"],
            project_dir=proj_a,
        )
        assert dep_a_v2["data"]["ok"] is True
        rel_a_v2 = dep_a_v2["data"]["release_id"]
        assert rel_a_v2.startswith("v2.0.0-")

        cid_a_v2 = node.verify_web(stack_a)
        assert cid_a_v2 != cid_a_v1, "v2 upgrade must recreate container with updated compose"
        assert node.stack_version_label(stack_a) == "v2.0.0"
        assert node.read_volume_marker(stack_a, "marker.txt") == marker_a, (
            "Persistent named volume marker lost across v1->v2 upgrade"
        )
        assert node.verify_web(stack_b) == cid_b_v1
        assert node.stack_version_label(stack_b) == "v1.0.0"
        assert node.read_volume_marker(stack_b, "marker.txt") == marker_b
        self._pass("B05: Instance A v1->v2 upgrade preserves named volume marker while Instance B stays untouched")

        # B05-3: Deploy unhealthy v3.0.0 -> real Docker health failure -> auto-rollback back to v2.0.0
        (proj_a / "deploy" / "docker-compose.yml").write_text(
            node.compose_v3_bad(), encoding="utf-8"
        )
        dep_a_v3 = self._run_cli(
            ["remote", "deploy", "--plan-profile", "stg-a", "--version", "3.0.0"],
            project_dir=proj_a,
        )
        assert dep_a_v3["data"]["ok"] is False, f"Unhealthy v3 must fail: {dep_a_v3}"
        assert dep_a_v3["data"]["rolled_back"] is True, f"Unhealthy v3 must auto-rollback: {dep_a_v3}"
        assert dep_a_v3["data"]["error_code"] == "HEALTHCHECK_TIMEOUT_ROLLED_BACK"

        cid_a_after_v3 = node.verify_web(stack_a)
        assert node.stack_version_label(stack_a) == "v2.0.0", (
            "Auto-rollback must restore live v2.0.0 container"
        )
        assert node.read_volume_marker(stack_a, "marker.txt") == marker_a
        hist_after_v3 = json.loads(
            (proj_a / ".wpmmcc-dev" / "remote-releases" / "stg-a.json").read_text(encoding="utf-8")
        )
        assert hist_after_v3["current_release"] == rel_a_v2
        assert hist_after_v3["previous_release"] == rel_a_v1
        self._pass("B05: Unhealthy v3 container fails real health probe & auto-rolls back to healthy v2")

        # B05-4: Explicit `remote rollback --to-release 1.0.0` restores live v1 container & preserves marker
        rb_a_v1 = self._run_cli(
            ["remote", "rollback", "--plan-profile", "stg-a", "--to-release", "1.0.0"],
            project_dir=proj_a,
        )
        assert rb_a_v1["data"]["ok"] is True
        assert rb_a_v1["data"]["rolled_back"] is True
        assert rb_a_v1["data"]["release_id"] == rel_a_v1

        cid_a_rb_v1 = node.verify_web(stack_a)
        assert cid_a_rb_v1 != cid_a_after_v3
        assert node.stack_version_label(stack_a) == "v1.0.0"
        assert node.read_volume_marker(stack_a, "marker.txt") == marker_a
        hist_after_rb = json.loads(
            (proj_a / ".wpmmcc-dev" / "remote-releases" / "stg-a.json").read_text(encoding="utf-8")
        )
        assert hist_after_rb["current_release"] == rel_a_v1
        assert node.verify_web(stack_b) == cid_b_v1
        assert node.read_volume_marker(stack_b, "marker.txt") == marker_b
        self._pass("B05: Explicit remote rollback --to-release 1.0.0 restores live v1 container & preserves volume marker")

        # B05-5: Wrong target, tier mismatch, swapped-target under lease, & revoked lease all fail closed
        wrong_tgt = self._run_cli(
            [
                "remote", "plan", "propose",
                "--expected-revision", "2",
                "--summary", "Bind nonexistent target",
                "--plan-profile", "bad-tgt",
                "--env-tier", "staging",
                "--strategy", "panel_connector",
                "--service-id", "web",
                "--target-id", "nonexistent-target",
                "--runtime-mode", "panel_managed",
            ],
            project_dir=proj_a,
            expect_ok=False,
        )
        assert wrong_tgt["error"]["code"] == "INVALID_PARAMS"

        tier_mismatch_cli = self._run_cli(
            [
                "remote", "plan", "propose",
                "--expected-revision", "2",
                "--summary", "Staging profile targeting production node",
                "--plan-profile", "bad-tier",
                "--env-tier", "staging",
                "--strategy", "panel_connector",
                "--service-id", "web",
                "--target-id", "prd-baota",
                "--runtime-mode", "panel_managed",
            ],
            project_dir=proj_a,
            expect_ok=False,
        )
        assert tier_mismatch_cli["error"]["code"] == "INVALID_PARAMS"

        st_prd_mix, body_prd_mix = self._ui_dispatch_raw(
            proj_a,
            {
                "command": "remote_plan_apply",
                "params": {
                    "expected_revision": 2,
                    "plan_profile": {
                        "profile_name": "prd-mix",
                        "env_tier": "production",
                        "strategy": "panel_connector",
                        "bindings": [
                            {
                                "service_id": "web",
                                "target_id": "stg-1panel",
                                "runtime_mode": "panel_managed",
                                "expose_policy": "public_tls",
                            }
                        ],
                    },
                },
            },
        )
        assert st_prd_mix != 200 or not body_prd_mix.get("ok"), (
            f"Production profile binding staging target MUST reject: {body_prd_mix}"
        )

        # Swapped target under active staging lease on Instance B MUST block both deploy & rollback
        self._ui_dispatch(
            proj_b,
            {
                "command": "remote_plan_apply",
                "params": {
                    "expected_revision": 2,
                    "activate_profile": "stg-b",
                    "plan_profile": {
                        "profile_name": "stg-b",
                        "env_tier": "staging",
                        "strategy": "panel_connector",
                        "bindings": [
                            {
                                "service_id": "web",
                                "target_id": "stg-1panel",
                                "runtime_mode": "panel_managed",
                                "panel_driver": "panel_1panel_v2",
                                "expose_policy": "public_tls",
                            }
                        ],
                    },
                },
            },
        )
        deploys_before_swap = self.panel_state.onepanel_deploys
        swap_dep_denied = self._run_cli(
            ["remote", "deploy", "--plan-profile", "stg-b", "--version", "2.0.0"],
            project_dir=proj_b,
            expect_ok=False,
        )
        assert swap_dep_denied["error"]["code"] == "AUTH_HUMAN_APPROVAL_REQUIRED", (
            f"Swapped target under lease must block deploy: {swap_dep_denied}"
        )
        swap_rb_denied = self._run_cli(
            ["remote", "rollback", "--plan-profile", "stg-b", "--to-release", "1.0.0"],
            project_dir=proj_b,
            expect_ok=False,
        )
        assert swap_rb_denied["error"]["code"] == "AUTH_HUMAN_APPROVAL_REQUIRED", (
            f"Swapped target under lease must block rollback: {swap_rb_denied}"
        )
        assert self.panel_state.onepanel_deploys == deploys_before_swap
        assert node.verify_web(stack_b) == cid_b_v1

        # Revoked lease on Instance A MUST block both deploy & rollback
        self._ui_dispatch(
            proj_a,
            {"command": "remote_staging_lease_revoke", "params": {"lease_id": None}},
        )
        deploys_before_rev = self.panel_state.onepanel_deploys
        rev_dep_denied = self._run_cli(
            ["remote", "deploy", "--plan-profile", "stg-a", "--version", "2.0.0"],
            project_dir=proj_a,
            expect_ok=False,
        )
        assert rev_dep_denied["error"]["code"] == "AUTH_HUMAN_APPROVAL_REQUIRED"
        rev_rb_denied = self._run_cli(
            ["remote", "rollback", "--plan-profile", "stg-a", "--to-release", "2.0.0"],
            project_dir=proj_a,
            expect_ok=False,
        )
        assert rev_rb_denied["error"]["code"] == "AUTH_HUMAN_APPROVAL_REQUIRED"
        assert self.panel_state.onepanel_deploys == deploys_before_rev
        assert node.verify_web(stack_a) == cid_a_rb_v1
        assert node.read_volume_marker(stack_a, "marker.txt") == marker_a
        self._pass("B05: Wrong target, tier mismatch, swapped-target lease, & revoked lease block deploy & rollback")

        # B05-6: Untouched control project C remained 100% unchanged
        assert not (proj_c / ".wpmmcc-dev" / "remote-plan.json").exists()
        assert not (proj_c / ".wpmmcc-dev" / "remote-releases").exists()
        assert self._snapshot_tree(proj_c) == ctrl_c_before, "Control project C was unexpectedly modified"
        self._pass("B05: Control project C remained 100% untouched across all deploy/upgrade/rollback operations")

        # B05-7: Explicit teardown of B05 instances & zero leftover containers/named volumes
        node.cleanup_stack(stack_a)
        node.cleanup_stack(stack_b)
        assert not node.containers(stack_a) and not node.volumes(stack_a)
        assert not node.containers(stack_b) and not node.volumes(stack_b)
        self._pass("B05: Full Docker container & named-volume cleanup verified (0 leftover)")

    def cleanup(self) -> None:
        if self.panel_srv is not None:
            try:
                self.panel_srv.shutdown()
                self.panel_srv.server_close()
            except Exception:
                pass
        if self.ui_proc is not None and self.ui_proc.poll() is None:
            self.ui_proc.terminate()
            try:
                self.ui_proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.ui_proc.kill()
        try:
            stop_fixture_owners(self.home_dir)
        except Exception:
            pass
        try:
            if self.panel_state.node:
                self.panel_state.node.cleanup()
        finally:
            if not self.keep_temp:
                shutil.rmtree(self.tmp_root, ignore_errors=True)


def main() -> int:
    parser = argparse.ArgumentParser(description="Run remote-deploy Agent broker E2E tests.")
    parser.add_argument("--target-dir", default=str(ROOT / "target" / "debug"))
    parser.add_argument("--keep-temp", action="store_true")
    parser.add_argument("--docker-node", action="store_true",
                        help="Deploy only the isolated nginx fixture on the local Docker engine")
    args = parser.parse_args()

    harness = BrokerE2E(Path(args.target_dir), keep_temp=args.keep_temp)
    try:
        harness.start(docker_node=args.docker_node)
        harness.run()
    finally:
        harness.cleanup()
    log(f"[OK] Remote Agent Broker E2E completed ({harness.passed} passed checks)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
