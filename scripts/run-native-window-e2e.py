#!/usr/bin/env python3
"""Real Native Tauri Window E2E Verification Harness.

Spins up a local mock Tauri v2 updater manifest server, launches the real
`wpmmcc-desktop` native binary in `--ui-e2e <report.json>` mode under an
isolated `--profile native-win-e2e`, verifies real WebView DOM interactions,
IPC commands, updater endpoint hits, DeepLink/BusEvent delivery, 3-step project
wizard, i18n toggle, 9 project and 11 global views, checkpoint file restore and the
Owner's own operation records, then stops that Owner and removes the isolated profile.

Usage:
  python3 scripts/run-native-window-e2e.py
  python3 scripts/run-native-window-e2e.py --binary /path/to/wpmmcc-desktop

Requires a desktop binary built with the `ui-e2e` Cargo feature (or a debug
build). Plain `cargo build --release -p wpmmcc-desktop` ignores `--ui-e2e` and
used to hang as a normal GUI — rebuild with:
  cargo build -p wpmmcc-desktop --release --features ui-e2e
"""

from __future__ import annotations

import argparse
import base64
from collections import deque
import hashlib
import http.server
import json
import os
import pathlib
import re
import runpy
import shutil
import signal
import socketserver
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import urllib.parse
from typing import Any

sys.dont_write_bytecode = True

SIGNING = runpy.run_path(str(pathlib.Path(__file__).with_name("verify-release-signing.py")))

DEFAULT_PROFILE = "native-win-e2e"
MOCK_SIGNATURE = "dW50cnVzdGVkIGNvbW1lbnQ6IG1vY2s="

BUGGY_APP_HTML = """<!doctype html>
<html lang="en">
  <head>
    <meta charset="UTF-8" />
    <title>Buggy Preview Target</title>
  </head>
  <body>
    <h1>Buggy Preview Target</h1>
    <script>
      (function () {
        var sent = false;
        function emitSyntheticTelemetry() {
          if (sent) return;
          sent = true;
          try {
            console.error("E2E synthetic console error from buggy-app");
          } catch (_) {}
          try {
            fetch("/__wpmmcc/telemetry", {
              method: "POST",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify({
                kind: "window_error",
                message: "E2E synthetic JS error from buggy-app",
                url: window.location.href,
                status: 500
              })
            }).catch(function () {});
          } catch (_) {}
        }
        window.addEventListener("load", function () {
          setTimeout(emitSyntheticTelemetry, 40);
        });
        setTimeout(emitSyntheticTelemetry, 120);
      })();
    </script>
  </body>
</html>
"""


def sign_ed25519_registry_envelope(
    seed: bytes,
    public: bytes,
    version: str,
    asset_kind: str,
    payload_json: str,
) -> dict:
    key_id = hashlib.sha256(public).hexdigest()
    now = int(time.time())
    issued_at = f"unix:{now}"
    expires_at = f"unix:{now + 30 * 24 * 60 * 60}"
    seq = max(1, now)
    schema_version = 2
    # REG-02 / CURRENT_ENVELOPE_SCHEMA_VERSION=2 canonical (issued_at + sequence bound).
    canonical = (
        f"wpmmcc-registry-v2\n{schema_version}\n{version}\n{asset_kind}\n{key_id}\n"
        f"{expires_at}\n{issued_at}\n{seq}\n{payload_json}"
    ).encode("utf-8")
    sig_bytes, _ = SIGNING["ed25519_sign"](seed, canonical)
    return {
        "version": version,
        "asset_kind": asset_kind,
        "payload_json": payload_json,
        "signature_b64": base64.b64encode(sig_bytes).decode("ascii"),
        "key_id": key_id,
        "expires_at": expires_at,
        "issued_at": issued_at,
        "sequence": seq,
        "schema_version": schema_version,
    }


def format_ephemeral_minisign_updater_pubkey(raw_pub_b64: str) -> str:
    raw_pub_32 = base64.b64decode(raw_pub_b64)
    if len(raw_pub_32) != 32:
        raise RuntimeError(f"Unexpected Ed25519 public key length: {len(raw_pub_32)}")
    seq_id = bytes(range(8))
    key_id = os.urandom(8)
    while key_id == seq_id:
        key_id = os.urandom(8)
    raw_42 = b"Ed" + key_id + raw_pub_32
    inner_b64 = base64.b64encode(raw_42).decode("ascii")
    outer_text = f"untrusted comment: ephemeral native-window-e2e updater pubkey\n{inner_b64}\n".encode("utf-8")
    return base64.b64encode(outer_text).decode("ascii")


def play_agent(
    cli: list[str], project: pathlib.Path, step: str, item_id: str | None = None
) -> str:
    """Act as an external agent: only the public CLI and files inside its own worktree."""
    artifact = "native-e2e-ade.txt" if item_id is None else "native-e2e-issue.txt"
    merged = project / artifact
    if step == "merged-file":
        return merged.read_text(encoding="utf-8") if merged.is_file() else ""

    def run(args: list[str]) -> str:
        done = subprocess.run(args, capture_output=True, text=True, timeout=60, cwd=project)
        if done.returncode != 0:
            raise RuntimeError(f"{args[-1]}: {(done.stdout + done.stderr)[-300:]}")
        return done.stdout.strip()

    ade = [*cli, "--project-dir", str(project), "ade"]
    assignments = json.loads(run([*ade, "list"]))["data"]["assignments"]
    kind = "board_task" if item_id is None else "test_bug"
    selected = next((item for item in assignments if item["item_kind"] == kind
                     and (item_id is None or item["item_id"] == item_id)), None)
    if selected is None:
        raise RuntimeError(f"ADE assignment not found for {item_id}")
    assignment = selected["assignment_id"]
    worktree = project / ".wpmmcc-dev" / "worktrees" / assignment
    if step == "change":
        (worktree / artifact).write_text("second version", encoding="utf-8")
        return "changed"
    worktree.mkdir(parents=True)
    git = ["git", "-C", str(worktree)]
    run([*git, "init", "-q"])
    # A plumbing commit works on machines without a configured Git identity.
    tree = run([*git, "write-tree"])
    commit = subprocess.run(
        [*git, "hash-object", "-t", "commit", "-w", "--stdin"], text=True, capture_output=True, check=True, timeout=60,
        input=f"tree {tree}\nauthor e2e <e2e> 0 +0000\ncommitter e2e <e2e> 0 +0000\n\nade-baseline\n",
    ).stdout.strip()
    run([*git, "update-ref", "HEAD", commit])
    (worktree / artifact).write_text("first version", encoding="utf-8")
    run([*ade, "claim", "--assignment-id", assignment, "--agent-id", "claude-code"])
    submitted = run([*ade, "submit", "--assignment-id", assignment, "--summary", "ready for review",
                     "--changed-file", artifact, "--worktree-path", str(worktree)])
    return json.loads(submitted)["data"]["l3_request_id"]


def build_mock_helper_server(projects_dir: pathlib.Path, cli: list[str]) -> tuple[socketserver.TCPServer, int, list[str], threading.Thread, str]:
    hits: list[str] = []
    hits_lock = threading.Lock()
    signed_envelope_box: dict[str, Any] = {}

    class MockHelperHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def do_GET(self) -> None:
            port = self.server.server_address[1]
            with hits_lock:
                hits.append(self.path)

            if self.path.startswith("/update"):
                manifest = {
                    "version": "9.9.9",
                    "notes": "mock release",
                    "pub_date": "2026-11-29T00:00:00Z",
                    "platforms": {
                        "darwin-x86_64": {
                            "signature": MOCK_SIGNATURE,
                            "url": f"http://127.0.0.1:{port}/mock.tar.gz",
                        },
                        "darwin-aarch64": {
                            "signature": MOCK_SIGNATURE,
                            "url": f"http://127.0.0.1:{port}/mock.tar.gz",
                        },
                        "linux-x86_64": {
                            "signature": MOCK_SIGNATURE,
                            "url": f"http://127.0.0.1:{port}/mock.tar.gz",
                        },
                        "linux-aarch64": {
                            "signature": MOCK_SIGNATURE,
                            "url": f"http://127.0.0.1:{port}/mock.tar.gz",
                        },
                        "windows-x86_64": {
                            "signature": MOCK_SIGNATURE,
                            "url": f"http://127.0.0.1:{port}/mock.tar.gz",
                        },
                        "windows-aarch64": {
                            "signature": MOCK_SIGNATURE,
                            "url": f"http://127.0.0.1:{port}/mock.tar.gz",
                        },
                    },
                }
                body = json.dumps(manifest).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return

            if self.path == "/mock.tar.gz":
                body = b""
                self.send_response(200)
                self.send_header("Content-Type", "application/gzip")
                self.send_header("Content-Length", "0")
                self.end_headers()
                self.wfile.write(body)
                return

            if (
                self.path == "/buggy-app"
                or self.path.startswith("/buggy-app/")
                or self.path.startswith("/buggy-app?")
            ):
                body = BUGGY_APP_HTML.encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("X-Frame-Options", "DENY")
                self.send_header("Access-Control-Allow-Origin", "*")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return

            if self.path.startswith(("/project-file?", "/ade-agent?")):
                # The page cannot touch the disk, so it edits and reads one project file through here.
                query = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
                project = pathlib.Path(query["dir"][0]).resolve()
                if projects_dir.resolve() not in project.parents or not project.is_dir():
                    self.send_response(403)
                    self.end_headers()
                    return
                status = 200
                if "step" in query:
                    try:
                        body = play_agent(
                            cli, project, query["step"][0], query.get("item_id", [None])[0]
                        ).encode("utf-8")
                    except (OSError, RuntimeError, ValueError, LookupError, subprocess.SubprocessError) as exc:
                        status, body = 500, repr(exc).encode("utf-8")
                else:
                    if query.get("check_tarball", ["0"])[0] == "1":
                        tarballs = [p for p in project.rglob("*.tar.gz") if p.is_file()]
                        body = str(len(tarballs)).encode("utf-8")
                    else:
                        allowed_files = ("native-e2e-restore.txt", "native-e2e-manual-fix.txt")
                        rel_name = query.get("file", ["native-e2e-restore.txt"])[0]
                        if rel_name not in allowed_files:
                            self.send_response(403)
                            self.end_headers()
                            return
                        probe = project / rel_name
                        if "content" in query:
                            probe.write_text(query["content"][0], encoding="utf-8")
                        body = probe.read_bytes() if probe.is_file() else b""
                self.send_response(status)
                self.send_header("Content-Type", "text/plain; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return

            if self.path == "/signed-mirrors.json":
                body = json.dumps(signed_envelope_box["envelope"]).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return

            self.send_response(404)
            self.end_headers()

    class ReusableThreadingTCPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
        daemon_threads = True
        allow_reuse_address = True

    server = ReusableThreadingTCPServer(("127.0.0.1", 0), MockHelperHandler)
    port = int(server.server_address[1])
    helper_base = f"http://127.0.0.1:{port}"

    seed = os.urandom(32)
    public = SIGNING["ed25519_public_key_from_seed"](seed)
    pubkey_b64 = base64.b64encode(public).decode("ascii")
    dummy_valid_sha256 = "a" * 64
    uv_platforms = {
        plat: {
            "url": f"{helper_base}/mirrors/official/uv-0.9.9.tar.gz",
            "cn_mirror": f"{helper_base}/mirrors/cn/uv-0.9.9.tar.gz",
            "archive_format": "tar.gz",
            "sha256": dummy_valid_sha256,
            "executable": "uv.exe" if plat.startswith("windows-") else "uv",
        }
        for plat in (
            "macos-aarch64",
            "macos-x86_64",
            "linux-x86_64",
            "linux-aarch64",
            "windows-x86_64",
            "windows-aarch64",
        )
    }
    mirrors_payload = json.dumps(
        {
            "schema_version": "2.0",
            "layers": {
                "binaries": {
                    "caddy": {
                        "official": f"{helper_base}/mirrors/official/caddy",
                        "cn_mirror": f"{helper_base}/mirrors/cn/caddy",
                    }
                },
                "package_managers": {
                    "cn": {"NPM_CONFIG_REGISTRY": f"{helper_base}/mirrors/cn/npm"},
                    "official": {"NPM_CONFIG_REGISTRY": f"{helper_base}/mirrors/official/npm"},
                },
            },
            "catalog": [
                {
                    "tool_id": "uv",
                    "display_name": "uv (Native Window E2E Signed Mirror)",
                    "version": "0.9.9",
                    "binary_name": "uv",
                    "archive_format": "tar.gz",
                    "install_strategy": "managed_archive",
                    "install_kind": "managed_archive",
                    "official": f"{helper_base}/mirrors/official/uv-0.9.9.tar.gz",
                    "cn_mirror": f"{helper_base}/mirrors/cn/uv-0.9.9.tar.gz",
                    "platforms": uv_platforms,
                }
            ],
        },
        separators=(",", ":"),
    )
    signed_envelope_box["envelope"] = sign_ed25519_registry_envelope(
        seed, public, "2026.11.30", "mirrors.json", mirrors_payload
    )

    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, port, hits, thread, pubkey_b64


def safe_cleanup_path(path: pathlib.Path, allowed_markers: tuple[str, ...]) -> None:
    try:
        resolved = path.expanduser().resolve()
    except OSError:
        return
    if not resolved.exists():
        return
    if not any(marker in str(resolved) for marker in allowed_markers):
        return
    shutil.rmtree(resolved, ignore_errors=True)


def verified_global_views(report: dict) -> bool:
    return report.get("global_views") == [
        "projects", "apps", "containers", "mcp", "agents", "solutions",
        "channels", "workflows", "servers", "tasks", "settings",
    ]


CLICKED_COMMANDS = {
    "board.upsert", "issue.create", "issue.claim", "issue.resolve", "issue.verify", "test.run",
    "vcs.checkpoint.create", "vcs.checkpoint.restore",
    "release.preflight", "release.prepare", "release.export", "project.reindex",
    "ade.task.assign", "ade.task.claim", "ade.task.submit", "ade.task.diff", "ade.task.review",
}
PAGE_READS = {
    "adapter.scan", "ade.task.list", "agent.run.list", "audit.log.list", "board.list", "brief.get",
    "change.delta.list", "decision.list", "deploy.history.list", "issue.list", "project.doc.list",
    "project.git_remote.get", "project.resource_bindings.get", "secret.list_keys", "vcs.checkpoint.status",
    "worktree.list",
}


def missing_operations(report: dict, commands: set[str]) -> list[str]:
    """Commands the Owner does not record as succeeded; page text alone can claim more than was done."""
    done = report.get("completed_operations")
    return sorted(c for c in commands if not isinstance(done, list) or f"{c}:succeeded" not in done)


def stop_owner(profile_data_dir: pathlib.Path) -> None:
    """The Owner outlives the window by design; left running, it writes the deleted profile back."""
    try:
        pid = json.loads((profile_data_dir / "daemon.json").read_text(encoding="utf-8"))["pid"]
        os.kill(pid, signal.SIGTERM)
    except (OSError, ValueError, KeyError, TypeError):
        return
    if os.name == "nt":
        time.sleep(1)
        return
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return
        time.sleep(0.1)
    print(f"[WARN] Owner PID {pid} is still running", file=sys.stderr, flush=True)


def run_desktop(cmd: list[str], env: dict[str, str], timeout: int) -> tuple[int | None, bool]:
    # Windows pipe readers can outlive the desktop if a WebView descendant inherits
    # a write handle. A regular file lets us wait for the desktop, not for pipe EOF.
    with tempfile.TemporaryFile() as output:
        proc = subprocess.Popen(
            cmd, env=env, stdin=subprocess.DEVNULL, stdout=output, stderr=subprocess.STDOUT,
        )
        print(f"[INFO] Desktop PID {proc.pid}; deadline: {timeout}s", flush=True)
        timed_out = False
        try:
            proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            timed_out = True
            print(f"[FAIL] Desktop PID {proc.pid} exceeded {timeout}s; terminating", file=sys.stderr, flush=True)
            try:
                proc.kill()
                proc.wait(timeout=5)
            except (OSError, subprocess.TimeoutExpired) as exc:
                print(f"[WARN] Could not terminate desktop PID {proc.pid}: {exc}", file=sys.stderr, flush=True)

        size = os.fstat(output.fileno()).st_size
        output.seek(0)
        log = output.read(size).decode("utf-8", errors="replace").strip()
        if log:
            print(f"[INFO] Desktop output:\n{log}", flush=True)
        return proc.returncode, timed_out


def read_env_control_trace(profile_data_dir: pathlib.Path) -> list[dict]:
    phases = deque(maxlen=64)
    path = profile_data_dir / "native-env-control.trace"
    pattern = re.compile(
        r"([0-9]{1,16}) (Status|Prepare|Up|Down|Logs|Exec) "
        r"(entered|recipe_loaded|context_start|context_ready|services_ready|status_ready|returned|"
        r"provider_(?:mise|uv|caddy|other)_(?:detect_start|health_start|health_ready)) ([0-9]{1,16})"
    )
    try:
        with path.open(encoding="utf-8", errors="replace") as source:
            for line in source:
                match = pattern.fullmatch(line.rstrip("\r\n"))
                if match:
                    seq, action, phase, elapsed = match.groups()
                    phases.append({
                        "sequence": int(seq), "action": action.lower(), "phase": phase,
                        "elapsed_ms": int(elapsed),
                    })
    except OSError:
        pass
    return list(phases)


def verified_project_views(report: dict) -> bool:
    expected = {"overview", "environment", "resources", "board", "preview", "issues", "safety", "collab", "delivery"}
    tabs = report.get("tabs")
    return (
        isinstance(tabs, list)
        and len(tabs) == report.get("tabs_verified") == len(expected)
        and all(isinstance(tab, dict) and tab.get("ok") is True and isinstance(tab.get("id"), str) for tab in tabs)
        and {tab["id"] for tab in tabs} == expected
    )


def main() -> int:
    repo_root = pathlib.Path(__file__).resolve().parent.parent
    desktop_name = "wpmmcc-desktop.exe" if os.name == "nt" else "wpmmcc-desktop"
    default_binary = repo_root / "target" / "debug" / desktop_name

    parser = argparse.ArgumentParser(description="Run native Tauri window E2E verification.")
    parser.add_argument(
        "--binary",
        type=pathlib.Path,
        default=default_binary,
        help=f"Path to compiled wpmmcc-desktop binary (default: {default_binary})",
    )
    parser.add_argument(
        "--profile",
        default=DEFAULT_PROFILE,
        help=f"Isolated wpmmcc profile name (default: {DEFAULT_PROFILE})",
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=180,
        help="Process timeout in seconds (default: 180)",
    )
    parser.add_argument(
        "--report-copy",
        type=pathlib.Path,
        default=None,
        help="Optional durable path to copy native-window-e2e-report.json for CI artifacts",
    )
    parser.add_argument(
        "--trace-env-control", action="store_true",
        help="Collect phase timings from the diagnostic build of the Owner CLI",
    )
    parser.add_argument(
        "--cli-bin",
        type=pathlib.Path,
        default=None,
        help=(
            "Path to wpmmcc-dev CLI used to spawn Owner. When the ui-e2e desktop binary lives in "
            "target/debug but CLI was only built under target/<triple>/release, stage a sibling "
            "copy next to the desktop binary so Owner can start."
        ),
    )
    args = parser.parse_args()
    if args.timeout <= 0:
        parser.error("--timeout must be positive")

    binary_path: pathlib.Path = args.binary.expanduser().resolve()
    if not binary_path.is_file():
        print(f"[FAIL] Native desktop binary not found: {binary_path}", file=sys.stderr)
        print(
            "       Build it first with: pnpm --filter wpmmcc-desktop build && "
            "cargo build -p wpmmcc-desktop --features ui-e2e",
            file=sys.stderr,
        )
        return 2

    # Desktop Owner resolves CLI as a sibling of current_exe (or staged profile bin_dir).
    # CI builds release CLI for the matrix target while ui-e2e desktop is host target/debug.
    cli_name = "wpmmcc-dev" + (".exe" if os.name == "nt" else "")
    sibling_cli = binary_path.parent / cli_name
    cli_src: pathlib.Path | None = None
    if args.cli_bin is not None:
        cli_src = args.cli_bin.expanduser().resolve()
    elif os.environ.get("WPMMCC_CLI_BIN"):
        cli_src = pathlib.Path(os.environ["WPMMCC_CLI_BIN"]).expanduser().resolve()
    if cli_src is not None:
        if not cli_src.is_file():
            print(f"[FAIL] CLI binary not found: {cli_src}", file=sys.stderr)
            return 2
        if sibling_cli.resolve() != cli_src.resolve():
            shutil.copy2(cli_src, sibling_cli)
            try:
                sibling_cli.chmod(sibling_cli.stat().st_mode | 0o111)
            except OSError:
                pass
            print(f"[INFO] Staged Owner CLI sibling: {cli_src} -> {sibling_cli}")
    elif not sibling_cli.is_file():
        print(
            f"[WARN] No sibling CLI at {sibling_cli}; Owner spawn may fail "
            "(pass --cli-bin / WPMMCC_CLI_BIN)",
            file=sys.stderr,
        )

    profile_name: str = args.profile
    home_dir = pathlib.Path.home()
    profile_data_dir = home_dir / f".wpmmcc-dev-{profile_name}"
    profile_projects_dir = home_dir / f"wpmmcc-projects-{profile_name}"
    cleanup_markers = (f".wpmmcc-dev-{profile_name}", f"wpmmcc-projects-{profile_name}")

    # Ensure fresh isolated state before launch
    safe_cleanup_path(profile_data_dir, cleanup_markers)
    safe_cleanup_path(profile_projects_dir, cleanup_markers)

    server: socketserver.TCPServer | None = None
    created_project_dir: pathlib.Path | None = None

    try:
        with tempfile.TemporaryDirectory(prefix="wpmmcc-native-win-e2e-") as tmpdir:
            tmp_path = pathlib.Path(tmpdir)
            server, port, helper_hits, _thread, registry_pubkey = build_mock_helper_server(
                profile_projects_dir, [str(sibling_cli), "--json", "--profile", profile_name],
            )
            helper_url = f"http://127.0.0.1:{port}"
            updater_url = f"{helper_url}/update.json"

            report_path = tmp_path / "native-window-e2e-report.json"
            env = os.environ.copy()
            env["WPMMCC_SECRET_BACKEND"] = "file"
            env["WPMMCC_UPDATER_ENDPOINT"] = updater_url
            env["WPMMCC_UPDATER_PUBKEY"] = format_ephemeral_minisign_updater_pubkey(registry_pubkey)
            env["WPMMCC_E2E_HELPER_URL"] = helper_url
            env["WPMMCC_E2E_REGISTRY_PUBKEY"] = registry_pubkey
            # Enforce offline personal operation: unreachable proxy blocks any accidental external internet access
            # while NO_PROXY allows our local loopback helper & Owner IPC.
            env["HTTP_PROXY"] = "http://127.0.0.1:1"
            env["HTTPS_PROXY"] = "http://127.0.0.1:1"
            env["ALL_PROXY"] = "http://127.0.0.1:1"
            if args.trace_env_control:
                env["WPMMCC_NATIVE_E2E_ENV_TRACE"] = "1"
            existing_no_proxy = env.get("NO_PROXY") or env.get("no_proxy") or ""
            no_proxy_parts = [p.strip() for p in existing_no_proxy.split(",") if p.strip()]
            for item in ("127.0.0.1", "localhost"):
                if item not in no_proxy_parts:
                    no_proxy_parts.append(item)
            no_proxy_val = ",".join(no_proxy_parts)
            env["NO_PROXY"] = no_proxy_val
            env["no_proxy"] = no_proxy_val

            cmd = [
                str(binary_path),
                "--profile",
                profile_name,
                "--ui-e2e",
                str(report_path),
            ]
            print(f"[INFO] Launching native Tauri window E2E: {' '.join(cmd)}")
            print(f"[INFO] Mock helper base URL: {helper_url}")
            print(f"[INFO] Mock updater endpoint: {updater_url}", flush=True)

            try:
                returncode, timed_out = run_desktop(cmd, env, args.timeout)
            except OSError as exc:
                print(f"[FAIL] Could not run native desktop: {exc}", file=sys.stderr)
                return 1
            print(f"[INFO] Desktop exit code: {returncode}", flush=True)
            print(f"[INFO] Mock helper requests: {helper_hits}", flush=True)

            trace = read_env_control_trace(profile_data_dir) if args.trace_env_control else []
            if args.trace_env_control:
                print(f"[INFO] Owner environment phases: {json.dumps(trace)}", flush=True)
            try:
                report = json.loads(report_path.read_text(encoding="utf-8"))
            except FileNotFoundError:
                print(f"[FAIL] Report JSON was not created at {report_path}", file=sys.stderr)
                return 1
            except (OSError, ValueError) as exc:
                print(f"[FAIL] Could not read report JSON at {report_path}: {exc}", file=sys.stderr)
                return 1
            if not isinstance(report, dict):
                print(f"[FAIL] Report JSON at {report_path} is not an object", file=sys.stderr)
                return 1
            if args.trace_env_control:
                report["env_control_trace"] = trace

            print("[INFO] Native WebView E2E Report:")
            print(json.dumps(report, indent=2, ensure_ascii=False))
            if args.report_copy is not None:
                copy_to = args.report_copy.expanduser().resolve()
                copy_to.parent.mkdir(parents=True, exist_ok=True)
                copy_to.write_text(
                    json.dumps(report, indent=2, ensure_ascii=False) + "\n",
                    encoding="utf-8",
                )
                print(f"[INFO] Copied report to {copy_to}")

            created_raw = report.get("created_project_dir")
            if isinstance(created_raw, str) and created_raw.strip():
                created_project_dir = pathlib.Path(created_raw.strip())

            exported_tarball_raw = report.get("exported_tarball_path")
            exported_tarball_path = (
                pathlib.Path(exported_tarball_raw.strip())
                if isinstance(exported_tarball_raw, str) and exported_tarball_raw.strip()
                else None
            )
            exported_tarball_exists = bool(
                exported_tarball_path is not None and exported_tarball_path.is_file()
            )
            export_manifest_verified = False
            export_manifest_detail = "missing tarball"
            if exported_tarball_exists and exported_tarball_path is not None:
                try:
                    with tarfile.open(exported_tarball_path, "r:gz") as tf:
                        members = tf.getnames()
                        has_manifest = "release-manifest.json" in members
                        has_deploy = "DEPLOY.md" in members
                        manifest_ok = False
                        if has_manifest:
                            mf = tf.extractfile("release-manifest.json")
                            if mf is not None:
                                parsed_mf = json.loads(mf.read().decode("utf-8"))
                                manifest_ok = isinstance(parsed_mf, dict) and bool(parsed_mf.get("version"))
                        export_manifest_verified = bool(has_manifest and has_deploy and manifest_ok)
                        export_manifest_detail = f"members={len(members)}, manifest={has_manifest}, deploy={has_deploy}"
                except Exception as exc:
                    export_manifest_detail = f"tar inspect error: {exc}"
            # REG-01: custom registry refresh installs under registry/custom/.
            mirrors_cached_path = profile_data_dir / "registry" / "custom" / "mirrors.json"
            mirrors_cached_exists = mirrors_cached_path.is_file()
            project_dir_still_on_disk = (
                created_project_dir is not None
                and created_project_dir.is_dir()
                and (created_project_dir / "wpmmcc.json").is_file()
            )

            # B02/J01 Restart Readback:
            # 1) Stop the Owner used by the native window, then launch a fresh Owner via CLI
            #    to confirm safe removal persisted while disk artifacts (restored file, manual fix,
            #    exported archive) remain intact.
            # 2) Reindex the preserved project directory, stop Owner AGAIN, then read back project,
            #    checkpoint, board, manual/preview issues, and release history from a second cold Owner.
            restart_removed_stays_absent = False
            restart_disk_artifacts_intact = False
            restart_readback_consistent = False
            restart_detail = "skipped"
            if (
                returncode == 0
                and report.get("ok") is True
                and created_project_dir is not None
                and project_dir_still_on_disk
                and sibling_cli.is_file()
            ):
                def run_offline_cli(cli_args: list[str], proj: pathlib.Path | None = None) -> dict[str, Any]:
                    cmd_cli = [str(sibling_cli), "--json", "--profile", profile_name]
                    if proj is not None:
                        cmd_cli.extend(["--project-dir", str(proj)])
                    cmd_cli.extend(cli_args)
                    proc_cli = subprocess.run(
                        cmd_cli, env=env, capture_output=True, text=True, timeout=45,
                    )
                    lines = [ln.strip() for ln in proc_cli.stdout.splitlines() if ln.strip().startswith("{")]
                    payload = json.loads(lines[-1]) if lines else {"ok": False, "raw": proc_cli.stdout + proc_cli.stderr}
                    return {"rc": proc_cli.returncode, "payload": payload}

                try:
                    stop_owner(profile_data_dir)
                    after_del_list = run_offline_cli(["projects", "list"])
                    del_projects = (after_del_list["payload"].get("data") or {}).get("projects") or []
                    canon_created = str(created_project_dir.resolve())
                    restart_removed_stays_absent = (
                        after_del_list["rc"] == 0
                        and after_del_list["payload"].get("ok") is True
                        and not any(
                            pathlib.Path(str(p.get("root_path", ""))).resolve() == created_project_dir.resolve()
                            for p in del_projects
                            if p.get("root_path")
                        )
                    )
                    restore_file = created_project_dir / "native-e2e-restore.txt"
                    manual_file = created_project_dir / "native-e2e-manual-fix.txt"
                    restart_disk_artifacts_intact = (
                        restore_file.is_file()
                        and restore_file.read_text(encoding="utf-8") == "before-checkpoint"
                        and manual_file.is_file()
                        and manual_file.read_text(encoding="utf-8") == "human-fixed-v1"
                        and exported_tarball_exists
                    )

                    # Reindex preserved directory, then force a second cold Owner restart and read back full state
                    reindexed = run_offline_cli(["projects", "reindex"], proj=created_project_dir)
                    stop_owner(profile_data_dir)

                    rb_projects = run_offline_cli(["projects", "list"])
                    rb_cp = run_offline_cli(["checkpoint", "status"], proj=created_project_dir)
                    rb_issues = run_offline_cli(["issue", "list"], proj=created_project_dir)
                    rb_board = run_offline_cli(["board", "list"], proj=created_project_dir)
                    rb_rel = run_offline_cli(["release", "history"], proj=created_project_dir)

                    rb_proj_list = (rb_projects["payload"].get("data") or {}).get("projects") or []
                    has_proj = any(
                        pathlib.Path(str(p.get("root_path", ""))).resolve() == created_project_dir.resolve()
                        for p in rb_proj_list
                        if p.get("root_path")
                    )
                    cp_id_expected = str(report.get("checkpoint_id") or "")
                    has_cp = (
                        rb_cp["rc"] == 0
                        and rb_cp["payload"].get("ok") is True
                        and bool(cp_id_expected)
                        and cp_id_expected in json.dumps(rb_cp["payload"], ensure_ascii=False)
                    )
                    issues_arr = (rb_issues["payload"].get("data") or {}).get("issues") or []
                    issue_by_id = {str(i.get("issue_id")): str(i.get("status")) for i in issues_arr}
                    manual_id_exp = str(report.get("manual_issue_id") or "")
                    preview_id_exp = str(report.get("preview_issue_id") or "")
                    has_issues = (
                        rb_issues["rc"] == 0
                        and rb_issues["payload"].get("ok") is True
                        and issue_by_id.get(manual_id_exp) == "closed"
                        and issue_by_id.get(preview_id_exp) == "closed"
                    )
                    board_cards = (rb_board["payload"].get("data") or {}).get("cards") or []
                    ade_title_exp = str(report.get("ade_board_title") or "")
                    manual_board_exp = str(report.get("manual_board_title") or "")
                    has_board = (
                        rb_board["rc"] == 0
                        and rb_board["payload"].get("ok") is True
                        and bool(ade_title_exp)
                        and bool(manual_board_exp)
                        and any(
                            ade_title_exp in str(c.get("title") or "") and c.get("column") == "testing"
                            for c in board_cards
                        )
                        and any(
                            c.get("title") == manual_board_exp and c.get("column") == "todo"
                            for c in board_cards
                        )
                    )
                    has_rel = (
                        rb_rel["rc"] == 0
                        and rb_rel["payload"].get("ok") is True
                        and "1.0.0" in json.dumps(rb_rel["payload"], ensure_ascii=False)
                    )
                    restart_readback_consistent = bool(
                        reindexed["rc"] == 0
                        and reindexed["payload"].get("ok") is True
                        and has_proj
                        and has_cp
                        and has_issues
                        and has_board
                        and has_rel
                    )
                    restart_detail = (
                        f"removed_absent={restart_removed_stays_absent}, disk_intact={restart_disk_artifacts_intact}, "
                        f"proj={has_proj}, cp={has_cp}, issues={has_issues}({issue_by_id}), "
                        f"board={has_board}, rel={has_rel}, canon={canon_created}"
                    )
                except Exception as exc:
                    restart_detail = f"restart readback error: {exc}"

            native_window = report.get("native_window") or {}
            updater_check = report.get("updater_check") or {}

            checks: list[tuple[str, bool, str]] = [
                ("exited before deadline", not timed_out, f"timeout={args.timeout}s"),
                ("exit_code == 0", returncode == 0, f"exit_code={returncode}"),
                ("report.ok == True", report.get("ok") is True, f"ok={report.get('ok')}, error={report.get('error')}"),
                (
                    "is_tauri_runtime == True",
                    report.get("is_tauri_runtime") is True,
                    f"is_tauri_runtime={report.get('is_tauri_runtime')}",
                ),
                (
                    "profile_name matches isolated profile",
                    report.get("profile_name") == profile_name,
                    f"profile_name={report.get('profile_name')}",
                ),
                (
                    "hw_doctor_ok == True",
                    report.get("hw_doctor_ok") is True,
                    f"hw_doctor_ok={report.get('hw_doctor_ok')}, hw_os={report.get('hw_os')}",
                ),
                (
                    "native_window.is_visible == True",
                    native_window.get("is_visible") is True,
                    f"native_window={native_window}",
                ),
                (
                    "wizard_project_created == True",
                    report.get("wizard_project_created") is True,
                    f"created_project_dir={created_raw}",
                ),
                (
                    "tabs_verified == 9 (exact 9 project views)",
                    verified_project_views(report),
                    f"tabs_verified={report.get('tabs_verified')}",
                ),
                (
                    "global_views == 11 (each becomes the active page with content)",
                    verified_global_views(report),
                    f"global_views={report.get('global_views')}",
                ),
                (
                    "i18n_toggled == True",
                    report.get("i18n_toggled") is True,
                    f"i18n_toggled={report.get('i18n_toggled')}",
                ),
                (
                    "deeplink_received == True",
                    report.get("deeplink_received") is True,
                    f"deeplink_received={report.get('deeplink_received')}",
                ),
                (
                    "bus_event_received == True",
                    report.get("bus_event_received") is True,
                    f"bus_event_received={report.get('bus_event_received')}",
                ),
                (
                    "issue_created_from_preview == True",
                    report.get("issue_created_from_preview") is True,
                    f"issue_created_from_preview={report.get('issue_created_from_preview')}, telemetry={report.get('preview_telemetry_count')}",
                ),
                (
                    "l3_cancel_worked == True",
                    report.get("l3_cancel_worked") is True,
                    f"l3_cancel_worked={report.get('l3_cancel_worked')}",
                ),
                (
                    "l3_cancel_kept_file == True (cancelled restore leaves the edited file)",
                    report.get("l3_cancel_kept_file") is True,
                    f"l3_cancel_kept_file={report.get('l3_cancel_kept_file')}",
                ),
                (
                    "checkpoint_file_restored == True (file content is back to the snapshot)",
                    report.get("checkpoint_file_restored") is True,
                    f"checkpoint_file_restored={report.get('checkpoint_file_restored')}",
                ),
                (
                    "checkpoint_restored == True",
                    report.get("checkpoint_restored") is True,
                    f"checkpoint_restored={report.get('checkpoint_restored')}",
                ),
                (
                    "export_l3_cancel_worked & no archive produced on cancel",
                    report.get("export_l3_cancel_worked") is True
                    and report.get("export_cancel_no_archive") is True,
                    f"cancel={report.get('export_l3_cancel_worked')}, no_archive={report.get('export_cancel_no_archive')}",
                ),
                (
                    "tarball_exported == True (and file on disk)",
                    report.get("tarball_exported") is True and exported_tarball_exists,
                    f"tarball_exported={report.get('tarball_exported')}, path={exported_tarball_raw}, exists={exported_tarball_exists}",
                ),
                (
                    "export_manifest_verified == True (release-manifest.json & DEPLOY.md)",
                    export_manifest_verified,
                    export_manifest_detail,
                ),
                (
                    "manual_issue_retest_ran & closed without Agent (pure human fix + api_check retest)",
                    report.get("manual_issue_retest_ran") is True
                    and report.get("manual_issue_closed_without_agent") is True,
                    f"manual_issue_id={report.get('manual_issue_id')}, retest={report.get('manual_issue_retest_ran')}, closed={report.get('manual_issue_closed_without_agent')}",
                ),
                (
                    "cloud_logged_out_verified & manual_board_card_created (pure human offline board card)",
                    report.get("cloud_logged_out_verified") is True
                    and report.get("manual_board_card_created") is True,
                    f"cloud_logged_out={report.get('cloud_logged_out_verified')}, manual_board_title={report.get('manual_board_title')}",
                ),
                (
                    "cli_view_verified == True (Settings -> Advanced -> CLI view rendered)",
                    report.get("cli_view_verified") is True,
                    f"cli_view_verified={report.get('cli_view_verified')}",
                ),
                (
                    "registry_refreshed == True (and mirrors.json cached)",
                    report.get("registry_refreshed") is True and mirrors_cached_exists,
                    f"registry_refreshed={report.get('registry_refreshed')}, cached={mirrors_cached_path}",
                ),
                (
                    "project_reindexed == True",
                    report.get("project_reindexed") is True,
                    f"project_reindexed={report.get('project_reindexed')}",
                ),
                (
                    "ade_stale_review_rejected == True (work changed after review is not merged)",
                    report.get("ade_stale_review_rejected") is True,
                    f"ade_stale_review_rejected={report.get('ade_stale_review_rejected')}",
                ),
                (
                    "ade_review_merged == True (refreshed review merges the shown version)",
                    report.get("ade_review_merged") is True,
                    f"ade_review_merged={report.get('ade_review_merged')}",
                ),
                (
                    "ade_board_pending_acceptance == True (Testing with 0/3 checks)",
                    report.get("ade_board_pending_acceptance") is True,
                    f"ade_board_pending_acceptance={report.get('ade_board_pending_acceptance')}",
                ),
                (
                    "ade_issue_pending_retest == True (issue is not closed by merge)",
                    report.get("ade_issue_pending_retest") is True,
                    f"ade_issue_pending_retest={report.get('ade_issue_pending_retest')}",
                ),
                (
                    "ade_issue_verified_explicitly == True (only explicit verification closes the issue)",
                    report.get("ade_issue_verified_explicitly") is True,
                    f"ade_issue_verified_explicitly={report.get('ade_issue_verified_explicitly')}",
                ),
                (
                    "ade_review_l3_cleared == True (no stale review confirmation)",
                    report.get("ade_review_l3_cleared") is True,
                    f"ade_review_l3_cleared={report.get('ade_review_l3_cleared')}",
                ),
                (
                    "Owner recorded every clicked command as succeeded",
                    not missing_operations(report, CLICKED_COMMANDS),
                    f"missing={missing_operations(report, CLICKED_COMMANDS)}",
                ),
                (
                    "Owner recorded every project page read as succeeded",
                    not missing_operations(report, PAGE_READS),
                    f"missing={missing_operations(report, PAGE_READS)}",
                ),
                (
                    "project_deleted_safe == True (directory preserved on disk)",
                    report.get("project_deleted_safe") is True and project_dir_still_on_disk,
                    f"project_deleted_safe={report.get('project_deleted_safe')}, dir_on_disk={project_dir_still_on_disk}",
                ),
                (
                    "restart_readback == True (safe removal persists, disk intact, cold restart restores full project state)",
                    restart_removed_stays_absent
                    and restart_disk_artifacts_intact
                    and restart_readback_consistent,
                    restart_detail,
                ),
                (
                    "safety_scope_aligned == True (Git Remote + .tplpkg/adopt inside Safety)",
                    report.get("safety_scope_aligned") is True,
                    f"safety_scope_aligned={report.get('safety_scope_aligned')}",
                ),
                (
                    "machine_ui_aligned == True (Docker mirrors, Orphan Volumes, Offline Runtime & Agent Adapters)",
                    report.get("machine_ui_aligned") is True,
                    f"machine_ui_aligned={report.get('machine_ui_aligned')}",
                ),
                (
                    "templates_global_scoped == True (empty-project hides .tplpkg pack)",
                    report.get("templates_global_scoped") is True,
                    f"templates_global_scoped={report.get('templates_global_scoped')}",
                ),
                (
                    "js_errors == []",
                    report.get("js_errors") == [],
                    f"js_errors={report.get('js_errors')}",
                ),
                (
                    "mock helper served /update.json, /buggy-app, and /signed-mirrors.json",
                    any(h.startswith("/update") for h in helper_hits)
                    and any(h.startswith("/buggy-app") for h in helper_hits)
                    and "/signed-mirrors.json" in helper_hits,
                    f"hits={helper_hits}",
                ),
                (
                    "updater detected mock release v9.9.9",
                    updater_check.get("update_available") is True
                    and updater_check.get("latest_version") == "9.9.9",
                    f"updater_check={updater_check}",
                ),
            ]
            if args.trace_env_control:
                status_phases: dict[int, set[str]] = {}
                for row in trace:
                    if row["action"] == "status":
                        status_phases.setdefault(row["sequence"], set()).add(row["phase"])
                expected_phases = {"status_ready"} | {
                    f"provider_{name}_{phase}"
                    for name in ("mise", "uv", "caddy")
                    for phase in ("detect_start", "health_start", "health_ready")
                }
                checks.append((
                    "Owner diagnostic recorded completed service status",
                    any(expected_phases <= phases for phases in status_phases.values()),
                    f"tracked_phases={len(trace)}",
                ))

            print("\n=== Native Tauri Window E2E Check Summary ===")
            all_passed = True
            for label, passed, detail in checks:
                mark = "PASS" if passed else "FAIL"
                print(f"[{mark}] {label}: {detail}")
                if not passed:
                    all_passed = False

            if not all_passed:
                return 1

            print("\n[PASS] All native Tauri WebView E2E checks passed!")
            return 0
    finally:
        if server is not None:
            server.shutdown()
            server.server_close()
        stop_owner(profile_data_dir)
        if created_project_dir is not None:
            safe_cleanup_path(created_project_dir, cleanup_markers)
        safe_cleanup_path(profile_data_dir, cleanup_markers)
        safe_cleanup_path(profile_projects_dir, cleanup_markers)
        print(f"[INFO] Cleaned up isolated profile dirs: {profile_data_dir}, {profile_projects_dir}")


if __name__ == "__main__":
    raise SystemExit(main())
