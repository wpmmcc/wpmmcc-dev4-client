#!/usr/bin/env python3
"""Verify real Cursor Agent discovery using product-generated project MCP configuration."""

import argparse
import http.client
import json
import os
from pathlib import Path
import re
import runpy
import secrets
import subprocess
import tempfile
import threading
import time

ROOT = Path(__file__).resolve().parents[1]
TOOLS = {
    "ade_task_claim", "ade_task_list", "ade_task_progress", "ade_task_submit",
    "data_connection_invoke", "data_connection_list", "deploy_recipe_submit",
    "env_control", "get_project_brief", "manage_issues", "manage_operation", "manage_spec",
    "prepare_release_artifacts", "request_user_decision", "submit_for_testing", "sync_project_assets",
    "update_board_card", "vcs_checkpoint", "workflow_inspect", "workflow_trigger",
}


def clean_env(home: Path, extra: dict[str, str] | None = None) -> dict[str, str]:
    env = {
        "HOME": str(home),
        "USERPROFILE": str(home),
        "PATH": os.defpath,
        "NO_PROXY": "127.0.0.1,localhost",
        "no_proxy": "127.0.0.1,localhost",
    }
    for key in ("LANG", "LC_ALL", "TMPDIR"):
        if key in os.environ:
            env[key] = os.environ[key]
    if extra:
        env.update(extra)
    return env


def stop_proc(proc: subprocess.Popen | None) -> None:
    if proc is None or proc.poll() is not None:
        return
    proc.terminate()
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=5)


class DesktopUiBridge:
    def __init__(self, desktop_bin: Path, home: Path, profile: str, extra_env: dict[str, str] | None = None):
        self.desktop_bin = desktop_bin
        self.home = home
        self.profile = profile
        self.extra_env = extra_env or {}
        self.token = secrets.token_hex(24)
        self.proc: subprocess.Popen | None = None
        self.host = "127.0.0.1"
        self.port = 0

    def start(self) -> None:
        env = clean_env(self.home, {**self.extra_env, "WPMMCC_UI_BRIDGE_TOKEN": self.token})
        self.proc = subprocess.Popen(
            [str(self.desktop_bin), "--profile", self.profile, "--ui-bridge", "127.0.0.1:0"],
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        assert self.proc.stdout is not None and self.proc.stderr is not None
        first_line = self.proc.stdout.readline().decode("utf-8", errors="replace").strip()
        if not first_line:
            err = self.proc.stderr.read().decode("utf-8", errors="replace")
            raise RuntimeError(f"wpmmcc-desktop --ui-bridge exited early: {err}")
        banner = json.loads(first_line)
        listen_addr = banner["listen_addr"]
        self.host, port_s = listen_addr.rsplit(":", 1)
        self.port = int(port_s)
        for stream in (self.proc.stdout, self.proc.stderr):
            threading.Thread(target=lambda s=stream: s.read(), daemon=True).start()
        deadline = time.monotonic() + 20.0
        while time.monotonic() < deadline:
            try:
                conn = http.client.HTTPConnection(self.host, self.port, timeout=2.0)
                conn.request("GET", "/api/ui/health")
                resp = conn.getresponse()
                raw = resp.read()
                conn.close()
                if resp.status == 200 and json.loads(raw).get("ok"):
                    return
            except Exception:
                pass
            time.sleep(0.15)
        raise RuntimeError("Timed out waiting for wpmmcc-desktop --ui-bridge /api/ui/health")

    def dispatch(self, project_dir: Path | None, request: dict) -> dict:
        body = json.dumps({
            "project_dir": str(project_dir) if project_dir is not None else None,
            "request": request,
        }).encode("utf-8")
        conn = http.client.HTTPConnection(self.host, self.port, timeout=30.0)
        try:
            conn.request(
                "POST",
                "/api/ui/dispatch",
                body=body,
                headers={
                    "Content-Type": "application/json",
                    "X-Wpmmcc-Ui-Token": self.token,
                },
            )
            resp = conn.getresponse()
            raw = resp.read()
            if resp.status != 200:
                raise RuntimeError(f"POST /api/ui/dispatch failed HTTP {resp.status}: {raw!r}")
            return json.loads(raw)
        finally:
            conn.close()

    def stop(self) -> None:
        stop_proc(self.proc)
        self.proc = None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cursor", type=Path, required=True, help="Actual Cursor Agent CLI executable")
    args = parser.parse_args()
    cursor = args.cursor.absolute()
    if not cursor.is_file() or not os.access(cursor, os.X_OK):
        parser.error("Cursor Agent executable is unavailable")

    # Do not inherit accounts, profiles, API keys, Git config, or MCP overrides.
    clean = {k: os.environ[k] for k in ("LANG", "LC_ALL", "TMPDIR") if k in os.environ}
    os.environ.clear()
    os.environ.update(clean, PATH=os.defpath)
    git_checks = runpy.run_path(str(ROOT / "scripts/verify-git-import-e2e.py"))
    cli = ROOT / "target/debug/wpmmcc-dev"
    desktop = ROOT / "target/debug/wpmmcc-desktop"

    with tempfile.TemporaryDirectory(prefix="wpmmcc-cursor-e2e-") as tmp:
        fixture = Path(tmp).resolve()
        profile = "cursor-adapter-e2e"
        home, bin_dir, project = (fixture / key for key in ("home", "bin", "project"))
        home.mkdir(mode=0o700)
        bin_dir.mkdir()
        (bin_dir / "cursor-agent").symlink_to(cursor)
        extra_env = {
            "PATH": os.pathsep.join([str(bin_dir), os.defpath]),
            "AGENT_CLI_CREDENTIAL_STORE": "file", "DO_NOT_TRACK": "1",
            "XDG_CACHE_HOME": str(home / ".cache"), "NODE_DISABLE_COMPILE_CACHE": "1", "NO_COLOR": "1",
        }
        env = clean_env(home, extra_env)
        base = [str(cli), "--json", "--profile", profile]
        owner = subprocess.Popen([*base, "__owner"], env=env, stdout=subprocess.DEVNULL)
        bridge = DesktopUiBridge(desktop, home, profile, extra_env=extra_env)

        def cli_call(*command):
            proc = subprocess.run([*base, *command], env=env, capture_output=True, text=True, timeout=20)
            data = json.loads(proc.stdout)
            assert proc.returncode == 0 and data["ok"], data.get("error")
            return data["data"]

        def adapter(status):
            result = bridge.dispatch(project, {"command": f"agent_{status}", "params": {
                "agent_id": "cursor", "scope": "project",
            }})
            assert result["ok"], result.get("error")
            return result["data"]

        try:
            git_checks["wait_owner"](home, profile, owner)
            detected = next(row for row in cli_call("agents", "scan") if row["id"] == "cursor")
            assert detected["status"] == "installed_not_connected", detected["status"]
            print("PASS Owner detects a Cursor Agent CLI-only installation", flush=True)

            cli_call("init", "--dir", str(project), "--name", "Cursor fixture", "--project-type", "script")
            subprocess.run(["git", "init", "-q", str(project)], env=env, check=True, timeout=10)
            nested = project / "src" / "nested"
            nested.mkdir(parents=True)
            cfg = project / ".cursor/mcp.json"
            cfg.parent.mkdir()
            other = {"command": "/usr/bin/false", "args": []}
            cfg.write_text(json.dumps({"mcpServers": {"user-fixture": other}}))

            bridge.start()
            status = adapter("install")
            assert status["status"] == "connected_healthy", status["status"]
            saved = json.loads(cfg.read_text())["mcpServers"]
            assert saved["user-fixture"] == other and Path(saved["wpmmcc-dev"]["command"]).is_file()
            assert (project / ".cursor/rules/wpmmcc-dev.mdc").is_file()

            def cursor_call(*command):
                proc = subprocess.run(
                    [str(cursor), "--trust", "--workspace", str(project), "mcp", *command],
                    cwd=nested, env=env, capture_output=True, text=True, timeout=25,
                )
                assert proc.returncode == 0, (command, proc.stdout[-1500:], proc.stderr[-1500:])
                return proc.stdout

            cursor_call("enable", "wpmmcc-dev")
            result = cursor_call("list-tools", "wpmmcc-dev")
            assert all(re.search(rf"\b{tool}\b", result) for tool in TOOLS), result
            assert not re.search(r"\b(project_delete|release_export|agent_install)\b", result), result
            print("PASS actual Cursor Agent from a nested cwd loaded 20 tools from Desktop-installed config", flush=True)

            adapter("uninstall")
            assert json.loads(cfg.read_text())["mcpServers"] == {"user-fixture": other}
            assert not (project / ".cursor/rules/wpmmcc-dev.mdc").exists()
            assert not (home / ".cursor/mcp.json").exists()
            print("PASS project uninstall preserved the other server and did not write global MCP config", flush=True)
        finally:
            bridge.stop()
            stop_proc(owner)


if __name__ == "__main__":
    main()
