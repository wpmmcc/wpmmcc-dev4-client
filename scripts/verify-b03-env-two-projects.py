#!/usr/bin/env python3
"""B03 E2E verification: zero-project machine probe, two simultaneous Compose + native projects,
fault isolation, multi-service rollback, port conflict rebind, safe/destructive delete & cleanup.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import secrets
import shlex
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
import uuid
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
HTTP_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))

NGINX_IMAGE_CANDIDATES = (
    "nginx:alpine",
    "nginx:1.27-alpine",
    "nginx:1.25-alpine",
    "nginx:stable-alpine",
)

NATIVE_SERVER_PY = """\
import http.server
import socketserver
import sys


class NoReuseTCPServer(socketserver.TCPServer):
    allow_reuse_address = sys.platform != "win32"


def main() -> None:
    port = int(sys.argv[1])
    tag = sys.argv[2]
    body = f"native-{tag}\\n".encode("utf-8")

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: object) -> None:
            return

    with NoReuseTCPServer(("127.0.0.1", port), Handler) as httpd:
        httpd.serve_forever()


if __name__ == "__main__":
    main()
"""


def wait_for(check: Any, label: str, seconds: float = 35.0, interval: float = 0.2) -> Any:
    deadline = time.monotonic() + seconds
    last_err: Exception | None = None
    while time.monotonic() < deadline:
        try:
            res = check()
            if res:
                return res
        except Exception as exc:
            last_err = exc
        time.sleep(interval)
    raise AssertionError(f"Timed out waiting for {label} (last_err={last_err})")


def http_request(
    url: str,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    json_body: Any = None,
    timeout: float = 10.0,
) -> tuple[int, bytes]:
    hdrs = dict(headers or {})
    body: bytes | None = None
    if json_body is not None:
        body = json.dumps(json_body).encode("utf-8")
        hdrs.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(url, data=body, headers=hdrs, method=method)
    try:
        with HTTP_OPENER.open(req, timeout=timeout) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as err:
        return err.code, err.read()


def http_expect_200(url: str, expected_substr: bytes, timeout_secs: float = 25.0) -> bytes:
    def _probe() -> bytes | None:
        status, data = http_request(url, timeout=3.0)
        if status == 200 and expected_substr in data:
            return data
        return None

    return wait_for(_probe, f"HTTP 200 {expected_substr!r} at {url}", seconds=timeout_secs)


def detect_local_docker_host(explicit_socket: Path | None, docker_bin: str) -> str:
    if explicit_socket is not None:
        resolved = explicit_socket.expanduser()
        if not resolved.is_absolute() or not resolved.is_socket():
            raise RuntimeError(f"--docker-socket must be an absolute Unix socket: {resolved}")
        return f"unix://{resolved}"

    env_host = os.environ.get("DOCKER_HOST", "").strip()
    if env_host.startswith("unix:///") or env_host.startswith("npipe:////./pipe/"):
        return env_host

    colima_sock = Path.home() / ".colima" / "default" / "docker.sock"
    if colima_sock.is_socket():
        return f"unix://{colima_sock}"

    ctx_probe = subprocess.run(
        [docker_bin, "context", "inspect", "--format", "{{.Endpoints.docker.Host}}"],
        capture_output=True,
        text=True,
        timeout=10,
    )
    if ctx_probe.returncode == 0:
        ep = ctx_probe.stdout.strip()
        if ep.startswith("unix:///") or ep.startswith("npipe:////./pipe/"):
            return ep

    default_sock = Path("/var/run/docker.sock")
    if default_sock.is_socket():
        return f"unix://{default_sock}"

    raise RuntimeError(
        "Unable to locate a local Docker/Colima socket via DOCKER_HOST, "
        "~/.colima/default/docker.sock, `docker context inspect`, or /var/run/docker.sock"
    )


def pick_cached_nginx_image(docker_bin: str, env: dict[str, str]) -> str:
    for candidate in NGINX_IMAGE_CANDIDATES:
        probe = subprocess.run(
            [docker_bin, "image", "inspect", "--format", "{{.Id}}", candidate],
            env=env,
            capture_output=True,
            text=True,
            timeout=10,
        )
        if probe.returncode == 0 and probe.stdout.strip():
            return candidate
    raise RuntimeError(
        "No cached nginx alpine image found locally (checked: "
        + ", ".join(NGINX_IMAGE_CANDIDATES)
        + "). Pull one before running this offline-proxy E2E."
    )


def build_isolated_env(home: Path, docker_host: str, docker_bin: Path) -> dict[str, str]:
    path_parts = [str(docker_bin.parent), str(Path(sys.executable).parent)]
    existing_path = os.environ.get("PATH", os.defpath)
    if existing_path:
        path_parts.append(existing_path)
    no_proxy = "127.0.0.1,localhost,::1,*.localhost,host.docker.internal"
    return {
        "PATH": os.pathsep.join(path_parts),
        "HOME": str(home),
        "USERPROFILE": str(home),
        "XDG_CONFIG_HOME": str(home / ".config"),
        "XDG_DATA_HOME": str(home / ".local" / "share"),
        "XDG_CACHE_HOME": str(home / ".cache"),
        "DOCKER_HOST": docker_host,
        "HTTP_PROXY": "http://127.0.0.1:1",
        "HTTPS_PROXY": "http://127.0.0.1:1",
        "http_proxy": "http://127.0.0.1:1",
        "https_proxy": "http://127.0.0.1:1",
        "NO_PROXY": no_proxy,
        "no_proxy": no_proxy,
        "WPMMCC_SECRET_BACKEND": "file",
        "WPMMCC_VAULT_PASSPHRASE": "b03-two-projects-ephemeral-vault-passphrase",
    }


def is_pid_alive(pid: int) -> bool:
    if pid <= 1:
        return False
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def port_is_listening(port: int) -> bool:
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=0.5):
            return True
    except OSError:
        return False


def compose_yaml(nginx_image: str) -> str:
    return f"""\
services:
  web:
    image: {nginx_image}
    pull_policy: never
    ports:
      - "127.0.0.1:${{WPMMCC_PORT_WEB}}:80"
    volumes:
      - ./site:/usr/share/nginx/html:ro
      - webdata:/var/cache/nginx
    cpus: 0.25
    mem_limit: 64m
    mem_reservation: 32m
    stop_grace_period: 2s
volumes:
  webdata: {{}}
"""


def workspace_toml_full(tag: str) -> str:
    start_cmd = json.dumps(f"{shlex.quote(sys.executable)} native_server.py {{{{port}}}} {tag}")
    return f"""\
schema_version = "1.0"
profile = "web"

[[services]]
id = "web"
label = "Compose Web ({tag})"
provider = "docker-compose"
workdir = "."
compose_file = "compose.yaml"
compose_service = "web"
port = 18310
health_url = "http://127.0.0.1:{{{{port}}}}/"

[[services]]
id = "api"
label = "Native Python API ({tag})"
provider = "mise"
workdir = "."
start_cmd = {start_cmd}
port = 18320
health_url = "http://127.0.0.1:{{{{port}}}}/"
"""


def workspace_toml_partial_fail(tag: str) -> str:
    start_cmd = json.dumps(f"{shlex.quote(sys.executable)} native_server.py {{{{port}}}} {tag}")
    return f"""\
schema_version = "1.0"
profile = "web"

[[services]]
id = "api"
label = "Native Python API ({tag})"
provider = "mise"
workdir = "."
start_cmd = {start_cmd}
port = 18320
health_url = "http://127.0.0.1:{{{{port}}}}/"

[[services]]
id = "broken"
label = "Immediate Crash Service"
provider = "mise"
workdir = "."
start_cmd = "echo 'intentional-startup-crash sk-b03leaktest1234567890' >&2; exit 7"
"""


class IsolatedOwnerHarness:
    """Runs an isolated-HOME `wpmmcc-dev __owner --ui-secret-stdin` for standalone CLI + L3 tests."""

    def __init__(self, cli_bin: Path, profile: str, home: Path, env: dict[str, str]) -> None:
        self.cli_bin = cli_bin
        self.profile = profile
        self.home = home
        self.env = env
        self.profile_dir = home / f".wpmmcc-dev-{profile}"
        self.ui_secret = secrets.token_hex(24)
        self.proc: subprocess.Popen[bytes] | None = None
        self.listen_addr = ""
        self.token = ""

    def start(self) -> None:
        self.proc = subprocess.Popen(
            [str(self.cli_bin), "__owner", "--profile", self.profile, "--ui-secret-stdin"],
            env=self.env,
            stdin=subprocess.PIPE,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
        )
        assert self.proc.stdin is not None and self.proc.stderr is not None
        self.proc.stdin.write(f"{self.ui_secret}\n".encode("utf-8"))
        self.proc.stdin.flush()
        self.proc.stdin.close()
        threading.Thread(target=lambda s=self.proc.stderr: s.read(), daemon=True).start()

        daemon_json = self.profile_dir / "daemon.json"

        def _ready() -> bool:
            assert self.proc is not None
            if self.proc.poll() is not None:
                raise RuntimeError(f"Isolated Owner exited prematurely (rc={self.proc.returncode})")
            if not daemon_json.is_file():
                return False
            info = json.loads(daemon_json.read_text(encoding="utf-8"))
            addr = str(info.get("listen_addr", "")).strip()
            tok = str(info.get("token", "")).strip()
            if not addr or not tok:
                return False
            code, _ = http_request(f"http://{addr}/health", timeout=1.5)
            if code == 200:
                self.listen_addr = addr
                self.token = tok
                return True
            return False

        wait_for(_ready, "isolated Owner daemon readiness", seconds=15.0, interval=0.1)

    def stop(self) -> None:
        if self.listen_addr and self.token:
            try:
                http_request(
                    f"http://{self.listen_addr}/v1/owner/shutdown",
                    method="POST",
                    headers={"Authorization": f"Bearer {self.token}"},
                    timeout=3.0,
                )
            except Exception:
                pass
        if self.proc is not None and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=5)
        self.proc = None

    def approve_l3(self, request_id: str) -> str:
        code, raw = http_request(
            f"http://{self.listen_addr}/v1/l3/approve",
            method="POST",
            headers={
                "Authorization": f"Bearer {self.token}",
                "X-Wpmmcc-Ui-Secret": self.ui_secret,
            },
            json_body={"request_id": request_id, "ttl_secs": 120},
            timeout=10.0,
        )
        if code != 200:
            raise AssertionError(f"POST /v1/l3/approve failed (HTTP {code}): {raw!r}")
        payload = json.loads(raw.decode("utf-8"))
        ticket = payload.get("ticket")
        assert isinstance(ticket, str) and ticket, payload
        return ticket

    def dispatch_ui(self, project_dir: Path | None, request: dict[str, Any]) -> dict[str, Any]:
        code, raw = http_request(
            f"http://{self.listen_addr}/v1/dispatch",
            method="POST",
            headers={
                "Authorization": f"Bearer {self.token}",
                "X-Wpmmcc-Ui-Secret": self.ui_secret,
                "X-Wpmmcc-Caller": "human_ui",
            },
            json_body={
                "caller": "HumanUi",
                "project_dir": str(project_dir) if project_dir is not None else None,
                "request": request,
            },
            timeout=30.0,
        )
        if code != 200:
            raise AssertionError(f"POST /v1/dispatch failed (HTTP {code}): {raw!r}")
        body = json.loads(raw.decode("utf-8"))
        return body["envelope"]

    def workspace_services(self, project_dir: Path) -> list[dict[str, Any]]:
        code, raw = http_request(
            f"http://{self.listen_addr}/v1/projects/workspace-services",
            method="POST",
            headers={"Authorization": f"Bearer {self.token}"},
            json_body={"project_dir": str(project_dir)},
            timeout=10.0,
        )
        if code != 200:
            raise AssertionError(
                f"POST /v1/projects/workspace-services failed (HTTP {code}): {raw!r}"
            )
        return json.loads(raw.decode("utf-8"))

    def cli(
        self,
        *args: str,
        project_dir: Path | None = None,
        expect_ok: bool = True,
        approve_l3: bool = False,
        timeout: float = 120.0,
    ) -> tuple[int, dict[str, Any]]:
        def _run_once(ui_ticket: str | None = None) -> tuple[int, dict[str, Any]]:
            cmd = [str(self.cli_bin), "--json", "--profile", self.profile]
            if project_dir is not None:
                cmd.extend(["--project-dir", str(project_dir)])
            if ui_ticket:
                cmd.extend(["--ui-ticket", ui_ticket])
            cmd.extend(args)
            proc = subprocess.run(
                cmd,
                env=self.env,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=timeout,
            )
            parsed: dict[str, Any] | None = None
            for line in reversed(proc.stdout.splitlines()):
                stripped = line.strip()
                if stripped.startswith("{") and stripped.endswith("}"):
                    try:
                        parsed = json.loads(stripped)
                        break
                    except json.JSONDecodeError:
                        continue
            if parsed is None:
                raise AssertionError(
                    f"CLI returned non-JSON (rc={proc.returncode}): {cmd}\n"
                    f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
                )
            return proc.returncode, parsed

        rc, env_json = _run_once()
        if approve_l3 and (rc != 0 or not env_json.get("ok")):
            err = env_json.get("error") or {}
            if err.get("code") == "AUTH_HUMAN_APPROVAL_REQUIRED":
                combined = f"{err.get('hint', '')} {err.get('message', '')}"
                match = re.search(r"l3req_[0-9a-f]{32}", combined)
                assert match is not None, f"Missing l3req token in L3 prompt: {env_json}"
                ticket = self.approve_l3(match.group(0))
                rc, env_json = _run_once(ui_ticket=ticket)

        if expect_ok:
            assert rc == 0 and env_json.get("ok") is True, (args, env_json)
        else:
            assert rc != 0 or env_json.get("ok") is False, f"Expected failure for {args}: {env_json}"
        return rc, env_json


def run_e2e(cli_bin: Path, docker_bin: Path, docker_host: str) -> None:
    profile = f"b03-two-proj-{uuid.uuid4().hex[:8]}"
    tmp_base: Path | None = None
    if sys.platform == "darwin":
        real_home = Path.home().resolve()
        default_tmp = Path(tempfile.gettempdir()).resolve()
        try:
            default_tmp.relative_to(real_home)
        except ValueError:
            tmp_base = real_home / ".cache" / "wpmmcc-e2e-tmp"
            tmp_base.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(
        prefix="wpmmcc-b03-env-",
        dir=str(tmp_base) if tmp_base is not None else None,
    ) as tmp:
        root = Path(tmp)
        home = root / "home"
        home.mkdir(mode=0o700)
        env = build_isolated_env(home, docker_host, docker_bin)
        nginx_image = pick_cached_nginx_image(str(docker_bin), env)
        print(f"Using cached image={nginx_image}, docker_host={docker_host}, profile={profile}", flush=True)

        owner = IsolatedOwnerHarness(cli_bin, profile, home, env)
        created_compose_projects: list[str] = []
        created_project_dirs: list[Path] = []
        blocker_sock: socket.socket | None = None

        def dock(*args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
            proc = subprocess.run(
                [str(docker_bin), *args],
                env=env,
                capture_output=True,
                text=True,
                timeout=30,
            )
            if check and proc.returncode != 0:
                raise RuntimeError(f"docker {' '.join(args)} failed: {proc.stderr.strip()}")
            return proc

        def compose_containers(compose_proj: str, all_states: bool = True) -> list[str]:
            flags = ["container", "ls", "-q", "--no-trunc"]
            if all_states:
                flags.append("--all")
            flags.extend(["--filter", f"label=com.docker.compose.project={compose_proj}"])
            out = dock(*flags).stdout.strip()
            return [line for line in out.splitlines() if line.strip()]

        def compose_volumes(compose_proj: str) -> list[str]:
            out = dock(
                "volume",
                "ls",
                "-q",
                "--filter",
                f"label=com.docker.compose.project={compose_proj}",
            ).stdout.strip()
            return [line for line in out.splitlines() if line.strip()]

        def compose_networks(compose_proj: str) -> list[str]:
            out = dock(
                "network",
                "ls",
                "-q",
                "--filter",
                f"label=com.docker.compose.project={compose_proj}",
            ).stdout.strip()
            return [line for line in out.splitlines() if line.strip()]

        def host_port_leases() -> dict[str, Any]:
            ledger = home / ".wpmmcc-dev-host" / "port_leases.json"
            if not ledger.is_file():
                return {"leases": {}, "updated_at": {}}
            return json.loads(ledger.read_text(encoding="utf-8"))

        def init_project(tag: str) -> tuple[Path, str, str]:
            proj_dir = root / f"proj-{tag}"
            owner.cli("init", "--dir", str(proj_dir), "--name", f"B03 {tag}", "--project-type", "web")
            brief = owner.cli("brief", project_dir=proj_dir)[1]["data"]
            project_id = brief["project"]["project_id"]
            compose_proj = f"wpmmcc-{project_id}"
            created_project_dirs.append(proj_dir)
            created_compose_projects.append(compose_proj)

            site_dir = proj_dir / "site"
            site_dir.mkdir(parents=True, exist_ok=True)
            (site_dir / "index.html").write_text(f"compose-project-{tag}\n", encoding="utf-8")
            (proj_dir / "native_server.py").write_text(NATIVE_SERVER_PY, encoding="utf-8")
            (proj_dir / "compose.yaml").write_text(compose_yaml(nginx_image), encoding="utf-8")
            (proj_dir / "workspace.toml").write_text(workspace_toml_full(tag), encoding="utf-8")
            return proj_dir, project_id, compose_proj

        def read_native_pid(proj_dir: Path, svc_id: str) -> int | None:
            pid_file = proj_dir / ".wpmmcc-dev" / "pids" / f"{svc_id}.json"
            if not pid_file.is_file():
                return None
            rec = json.loads(pid_file.read_text(encoding="utf-8"))
            pid = rec.get("pid")
            return int(pid) if isinstance(pid, int) and pid > 0 else None

        try:
            owner.start()

            # ------------------------------------------------------------------
            # 1. Zero-project machine probe (project_dir=None)
            # ------------------------------------------------------------------
            doc_data = owner.cli("doctor")[1]["data"]
            docker_status = doc_data.get("docker_status") or {}
            assert docker_status.get("cli_available") is True, docker_status
            assert docker_status.get("compose_available") is True, docker_status
            assert docker_status.get("daemon_reachable") is True, docker_status
            assert docker_status.get("endpoint") == docker_host, (
                f"hw.doctor endpoint mismatch: got {docker_status.get('endpoint')!r}, expected {docker_host!r}"
            )
            tools_map = {t["name"]: t for t in doc_data.get("tools", [])}
            assert tools_map.get("docker", {}).get("installed") is True, tools_map.get("docker")
            assert tools_map.get("python3", {}).get("installed") is True, tools_map.get("python3")

            setup_data = owner.cli("hw", "setup-check")[1]["data"]
            checks_by_id = {c["id"]: c for c in setup_data.get("checks", [])}
            assert len(checks_by_id) == 5, checks_by_id
            assert checks_by_id["docker"]["status"] == "pass", checks_by_id["docker"]

            rt_data = owner.cli("runtime", "list")[1]["data"]
            assert isinstance(rt_data, dict), rt_data

            img_data = owner.cli("container", "images-list")[1]["data"]
            assert img_data.get("engine_reachable") is True, img_data
            assert len(img_data.get("images", [])) >= 1, img_data

            running_zero = owner.cli("env", "running")[1]["data"]
            assert running_zero.get("services") == [], running_zero
            print("PASS [1/3] Zero-project machine probe (doctor, hw setup-check, runtime list, container images-list, env running)", flush=True)

            # ------------------------------------------------------------------
            # 2. Two simultaneous projects (Project A + Project B: Compose + native Python)
            # ------------------------------------------------------------------
            dir_a, pid_a, compose_a = init_project("a")
            dir_b, pid_b, compose_b = init_project("b")

            up_a = owner.cli("env", "up", "--service", "all", project_dir=dir_a)[1]["data"]
            up_b = owner.cli("env", "up", "--service", "all", project_dir=dir_b)[1]["data"]

            ports_a = up_a["allocated_ports"]
            ports_b = up_b["allocated_ports"]
            port_a_web, port_a_api = int(ports_a["web"]), int(ports_a["api"])
            port_b_web, port_b_api = int(ports_b["web"]), int(ports_b["api"])
            assert len({port_a_web, port_a_api, port_b_web, port_b_api}) == 4, (ports_a, ports_b)

            http_expect_200(f"http://127.0.0.1:{port_a_web}/", b"compose-project-a")
            http_expect_200(f"http://127.0.0.1:{port_a_api}/", b"native-a")
            http_expect_200(f"http://127.0.0.1:{port_b_web}/", b"compose-project-b")
            http_expect_200(f"http://127.0.0.1:{port_b_api}/", b"native-b")

            (cid_a,) = compose_containers(compose_a)
            (cid_b,) = compose_containers(compose_b)
            assert cid_a != cid_b
            vols_a = compose_volumes(compose_a)
            vols_b = compose_volumes(compose_b)
            nets_a = compose_networks(compose_a)
            nets_b = compose_networks(compose_b)
            assert vols_a and vols_b and set(vols_a).isdisjoint(set(vols_b)), (vols_a, vols_b)
            assert nets_a and nets_b and set(nets_a).isdisjoint(set(nets_b)), (nets_a, nets_b)
            assert vols_a[0].startswith(f"{compose_a}_"), vols_a
            assert vols_b[0].startswith(f"{compose_b}_"), vols_b

            pid_a_native = read_native_pid(dir_a, "api")
            assert pid_a_native is not None and is_pid_alive(pid_a_native)

            # Verify workspace-services, project.resources.list, project.resource_bindings, env running
            svcs_a = owner.workspace_services(dir_a)
            svcs_b = owner.workspace_services(dir_b)
            assert {s["id"] for s in svcs_a} == {"web", "api"}, svcs_a
            assert {s["id"] for s in svcs_b} == {"web", "api"}, svcs_b

            res_a = owner.cli("projects", "resources", project_dir=dir_a)[1]["data"]
            res_b = owner.cli("projects", "resources", project_dir=dir_b)[1]["data"]
            assert res_a["project_id"] == pid_a and res_b["project_id"] == pid_b, (res_a, res_b)
            assert any(r["kind"] == "port_lease" for r in res_a["rows"]), res_a
            assert any(r["kind"] == "port_lease" for r in res_b["rows"]), res_b

            for pdir, pid, tag in ((dir_a, pid_a, "a"), (dir_b, pid_b, "b")):
                save_env = owner.dispatch_ui(
                    pdir,
                    {
                        "command": "project_resource_bindings_save",
                        "params": {
                            "bindings": {
                                "project_dir": str(pdir),
                                "project_id": pid,
                                "container_ids": [f"ctr-{tag}"],
                                "app_ids": [],
                                "data_connection_ids": [],
                                "server_ids": [f"srv-{tag}"],
                            }
                        },
                    },
                )
                assert save_env.get("ok") is True, save_env

            bind_a = owner.dispatch_ui(
                dir_a,
                {"command": "project_resource_bindings_get", "params": {"project_dir": str(dir_a)}},
            )["data"]["bindings"]
            bind_b = owner.dispatch_ui(
                dir_b,
                {"command": "project_resource_bindings_get", "params": {"project_dir": str(dir_b)}},
            )["data"]["bindings"]
            assert bind_a["server_ids"] == ["srv-a"] and bind_a["container_ids"] == ["ctr-a"], bind_a
            assert bind_b["server_ids"] == ["srv-b"] and bind_b["container_ids"] == ["ctr-b"], bind_b

            running_both = owner.cli("env", "running")[1]["data"]["services"]
            running_map = {(r["project_id"], r["service_id"]): r for r in running_both}
            assert set(running_map.keys()) == {
                (pid_a, "web"),
                (pid_a, "api"),
                (pid_b, "web"),
                (pid_b, "api"),
            }, running_map
            assert running_map[(pid_a, "web")]["port"] == port_a_web
            assert running_map[(pid_a, "api")]["port"] == port_a_api
            assert running_map[(pid_b, "web")]["port"] == port_b_web
            assert running_map[(pid_b, "api")]["port"] == port_b_api
            print("PASS [2/3] Two simultaneous Compose + native projects verified (ports, HTTP 200, containers/networks/volumes, resources, bindings, running inventory)", flush=True)

            def assert_project_a_healthy() -> None:
                assert compose_containers(compose_a) == [cid_a], "Project A container changed or disappeared"
                assert compose_volumes(compose_a) == vols_a, "Project A volume changed or disappeared"
                http_expect_200(f"http://127.0.0.1:{port_a_web}/", b"compose-project-a", timeout_secs=5.0)
                http_expect_200(f"http://127.0.0.1:{port_a_api}/", b"native-a", timeout_secs=5.0)
                cur_pid = read_native_pid(dir_a, "api")
                assert cur_pid == pid_a_native and is_pid_alive(pid_a_native), (
                    f"Project A native PID changed/died: expected {pid_a_native}, got {cur_pid}"
                )

            # ------------------------------------------------------------------
            # 3a. Fault isolation: invalid recipe & unsafe compose on Project B
            # ------------------------------------------------------------------
            owner.cli("env", "down", "--service", "all", project_dir=dir_b)
            assert not compose_containers(compose_b)
            assert read_native_pid(dir_b, "api") is None

            orig_recipe_b = (dir_b / "workspace.toml").read_text(encoding="utf-8")
            orig_compose_b = (dir_b / "compose.yaml").read_text(encoding="utf-8")

            try:
                (dir_b / "workspace.toml").write_text(
                    'schema_version = "1.0"\nprofile = "web"\n[[services]]\n'
                    'id = "bad"\nlabel = "Bad"\nprovider = "unsupported-engine"\n',
                    encoding="utf-8",
                )
                owner.cli("env", "up", "--service", "all", project_dir=dir_b, expect_ok=False)
                assert_project_a_healthy()

                (dir_b / "workspace.toml").write_text(orig_recipe_b, encoding="utf-8")
                (dir_b / "compose.yaml").write_text(
                    orig_compose_b.replace(
                        "./site:/usr/share/nginx/html:ro",
                        f"{dir_a / 'site'}:/usr/share/nginx/html:ro",
                    ),
                    encoding="utf-8",
                )
                _, unsafe_env = owner.cli(
                    "env", "up", "--service", "web", project_dir=dir_b, expect_ok=False
                )
                assert (unsafe_env.get("error") or {}).get("code") == "INVALID_PARAMS", unsafe_env
                assert not compose_containers(compose_b)
                assert_project_a_healthy()
            finally:
                (dir_b / "workspace.toml").write_text(orig_recipe_b, encoding="utf-8")
                (dir_b / "compose.yaml").write_text(orig_compose_b, encoding="utf-8")
            print("PASS [3a] Invalid recipe & unsafe compose on Project B rejected cleanly; Project A unaffected", flush=True)

            # ------------------------------------------------------------------
            # 3b. Partial failure on multi-service `env up --service all` -> rollback
            # ------------------------------------------------------------------
            try:
                (dir_b / "workspace.toml").write_text(
                    workspace_toml_partial_fail("b"), encoding="utf-8"
                )
                _, partial_env = owner.cli(
                    "env", "up", "--service", "all", project_dir=dir_b, expect_ok=False
                )
                err_msg = json.dumps(partial_env, ensure_ascii=False)
                assert "sk-b03leaktest1234567890" not in err_msg, (
                    f"Raw secret leaked in partial-failure error: {err_msg}"
                )
                pids_dir_b = dir_b / ".wpmmcc-dev" / "pids"
                leftover_pids_b = list(pids_dir_b.glob("*.json")) if pids_dir_b.is_dir() else []
                assert not leftover_pids_b, f"Partial failure left stale PID files on Project B: {leftover_pids_b}"
                running_after_partial = owner.cli("env", "running")[1]["data"]["services"]
                assert not any(r["project_id"] == pid_b for r in running_after_partial), (
                    f"Project B still listed as running after rollback: {running_after_partial}"
                )
                assert not port_is_listening(port_b_api), (
                    f"Service 1 port {port_b_api} is still listening after rollback"
                )
                assert_project_a_healthy()
            finally:
                (dir_b / "workspace.toml").write_text(orig_recipe_b, encoding="utf-8")
            print("PASS [3b] Multi-service partial failure rolled back Service 1 cleanly (0 orphan PIDs/processes); Project A unaffected", flush=True)

            # ------------------------------------------------------------------
            # 3c. External port conflict on stopped Project B's leased port -> rebind
            # ------------------------------------------------------------------
            status_b = owner.cli("env", "status", project_dir=dir_b)[1]["data"]
            old_b_api_port = int(status_b["allocated_ports"]["api"])
            blocker_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            if sys.platform != "win32":
                blocker_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            blocker_sock.bind(("127.0.0.1", old_b_api_port))
            blocker_sock.listen(1)

            up_b_api = owner.cli("env", "up", "--service", "api", project_dir=dir_b)[1]["data"]
            new_b_api_port = int(up_b_api["port"])
            assert new_b_api_port != old_b_api_port, (
                f"Expected port rebind away from occupied {old_b_api_port}, got {new_b_api_port}"
            )
            assert new_b_api_port not in {port_a_web, port_a_api}, (new_b_api_port, ports_a)
            http_expect_200(f"http://127.0.0.1:{new_b_api_port}/", b"native-b")
            assert_project_a_healthy()

            blocker_sock.close()
            blocker_sock = None
            print(f"PASS [3c] External port conflict on stopped lease {old_b_api_port} cleanly rebound to {new_b_api_port}; Project A unaffected", flush=True)

            # ------------------------------------------------------------------
            # 3d. `env down` on Project B preserves volume; Project A untouched
            # ------------------------------------------------------------------
            owner.cli("env", "up", "--service", "web", project_dir=dir_b)
            assert compose_containers(compose_b)
            owner.cli("env", "down", "--service", "all", project_dir=dir_b)
            assert not compose_containers(compose_b)
            assert read_native_pid(dir_b, "api") is None
            assert compose_volumes(compose_b) == vols_b, "env down must preserve Project B named volume"
            assert_project_a_healthy()
            print("PASS [3d] `env down` stopped Project B while preserving its named volume; Project A container ID & HTTP 200 unchanged", flush=True)

            # ------------------------------------------------------------------
            # 3e. Safe `projects delete` (`delete_volumes=false`) + `--delete-volumes` on Project C
            # ------------------------------------------------------------------
            del_b = owner.cli(
                "projects", "delete", "--project-id", pid_b, approve_l3=True
            )[1]["data"]
            assert del_b["files_purged"] is False and dir_b.is_dir(), del_b
            assert not compose_containers(compose_b)
            assert compose_volumes(compose_b) == vols_b, "safe delete must preserve Project B volume"

            tombstones = owner.cli("projects", "orphan-volumes")[1]["data"]["tombstones"]
            tomb_b = next(
                (t for t in tombstones if t["project_id"] == pid_b and t["compose_project"] == compose_b),
                None,
            )
            assert tomb_b is not None, f"Missing orphan volume tombstone for {pid_b}: {tombstones}"

            ledger_after_del_b = host_port_leases()
            assert not any(f"::{pid_b}::" in v for v in ledger_after_del_b["leases"].values()), (
                f"Project B host port leases leaked after delete: {ledger_after_del_b}"
            )
            assert any(f"::{pid_a}::" in v for v in ledger_after_del_b["leases"].values()), (
                f"Project A host port leases unexpectedly disappeared: {ledger_after_del_b}"
            )
            assert_project_a_healthy()

            # Project C: start -> delete with --purge-files --delete-volumes
            dir_c, pid_c, compose_c = init_project("c")
            up_c = owner.cli("env", "up", "--service", "all", project_dir=dir_c)[1]["data"]
            port_c_web, port_c_api = int(up_c["allocated_ports"]["web"]), int(up_c["allocated_ports"]["api"])
            http_expect_200(f"http://127.0.0.1:{port_c_web}/", b"compose-project-c")
            http_expect_200(f"http://127.0.0.1:{port_c_api}/", b"native-c")
            vols_c = compose_volumes(compose_c)
            assert vols_c, "Project C must create its own named volume"
            ledger_with_c = host_port_leases()
            assert any(f"::{pid_c}::" in v for v in ledger_with_c["leases"].values()), ledger_with_c

            del_c = owner.cli(
                "projects",
                "delete",
                "--project-id",
                pid_c,
                "--purge-files",
                "--delete-volumes",
                approve_l3=True,
            )[1]["data"]
            assert del_c["files_purged"] is True and not dir_c.exists(), del_c
            assert not compose_containers(compose_c), "Project C containers must be removed"
            assert not compose_volumes(compose_c), "Project C volumes must be removed with --delete-volumes"
            assert compose_volumes(compose_b) == vols_b, "Project B preserved volume must stay untouched"
            ledger_after_del_c = host_port_leases()
            assert not any(f"::{pid_c}::" in v for v in ledger_after_del_c["leases"].values()), (
                f"Project C host port leases leaked after delete: {ledger_after_del_c}"
            )
            assert any(f"::{pid_a}::" in v for v in ledger_after_del_c["leases"].values()), (
                f"Project A host port leases unexpectedly disappeared: {ledger_after_del_c}"
            )
            assert_project_a_healthy()
            print("PASS [3e] Safe delete recorded orphan volume tombstone & released host leases; `--delete-volumes` removed only Project C while Project A stayed untouched", flush=True)

            # ------------------------------------------------------------------
            # 3f. Final cleanup of Project B orphan volume + Project A teardown
            # ------------------------------------------------------------------
            for vol in vols_b:
                dock("volume", "rm", vol)
            owner.cli(
                "projects",
                "orphan-volume-clear",
                "--tombstone-id",
                tomb_b["id"],
                approve_l3=True,
            )
            assert owner.cli("projects", "orphan-volumes")[1]["data"]["tombstones"] == []

            del_a = owner.cli(
                "projects",
                "delete",
                "--project-id",
                pid_a,
                "--purge-files",
                "--delete-volumes",
                approve_l3=True,
            )[1]["data"]
            assert del_a["files_purged"] is True and not dir_a.exists(), del_a
            assert owner.cli("env", "running")[1]["data"]["services"] == []
            assert not is_pid_alive(pid_a_native), f"Project A native PID {pid_a_native} still alive"
            for proj in (compose_a, compose_b, compose_c):
                assert not compose_containers(proj), f"Leftover containers for {proj}"
                assert not compose_volumes(proj), f"Leftover volumes for {proj}"
            ledger_final = host_port_leases()
            assert ledger_final["leases"] == {}, f"Leftover host port leases: {ledger_final}"
            print("PASS [3f] Final stop & teardown verified: 0 leftover test containers, volumes, processes, or host port leases", flush=True)
        finally:
            if blocker_sock is not None:
                try:
                    blocker_sock.close()
                except OSError:
                    pass
            # Terminate any surviving native test PIDs if an assertion failed mid-run.
            for pdir in created_project_dirs:
                pids_dir = pdir / ".wpmmcc-dev" / "pids"
                if pids_dir.is_dir():
                    for pfile in pids_dir.glob("*.json"):
                        try:
                            rec = json.loads(pfile.read_text(encoding="utf-8"))
                            pid = rec.get("pid")
                            if isinstance(pid, int) and pid > 1 and is_pid_alive(pid):
                                os.kill(pid, signal.SIGTERM)
                        except Exception:
                            pass
            # Clean up ONLY Docker resources created by this test run.
            for compose_proj in reversed(created_compose_projects):
                try:
                    cids = compose_containers(compose_proj, all_states=True)
                    if cids:
                        dock("container", "rm", "-f", *cids, check=False)
                    vols = compose_volumes(compose_proj)
                    if vols:
                        dock("volume", "rm", "-f", *vols, check=False)
                    nets = compose_networks(compose_proj)
                    if nets:
                        dock("network", "rm", *nets, check=False)
                except Exception:
                    pass
            owner.stop()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--target-dir",
        type=Path,
        default=ROOT / "target" / "debug",
        help="Cargo target directory containing `wpmmcc-dev` (default: target/debug)",
    )
    parser.add_argument(
        "--docker-socket",
        type=Path,
        default=None,
        help="Optional explicit local Docker Unix socket (auto-detected if omitted)",
    )
    args = parser.parse_args()

    cli_name = "wpmmcc-dev.exe" if os.name == "nt" else "wpmmcc-dev"
    cli_bin = (args.target_dir / cli_name).resolve()
    if not cli_bin.is_file() or not os.access(cli_bin, os.X_OK):
        parser.error(f"Executable wpmmcc-dev CLI not found at {cli_bin}")

    docker_which = shutil.which("docker")
    if not docker_which:
        parser.error("`docker` CLI not found in PATH")
    docker_bin = Path(docker_which).resolve()
    docker_host = detect_local_docker_host(args.docker_socket, str(docker_bin))
    run_e2e(cli_bin, docker_bin, docker_host)


if __name__ == "__main__":
    main()
