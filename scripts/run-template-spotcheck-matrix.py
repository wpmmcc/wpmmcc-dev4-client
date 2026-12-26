#!/usr/bin/env python3
"""Multi-Round 6-OS Representative Template Spot-Check Suite.

Exercises BOTH Official Templates (live Official Website / Portal) AND Channel
Templates (live Channel Server) through the REAL compiled `wpmmcc-desktop`
UI-Bridge (`POST /api/ui/dispatch`), `wpmmcc-dev --json` CLI, `wpmmcc-dev-mcp`,
and `wpmmcc-workflow-runner` binaries across all 6 OS platforms:
  linux-x64, linux-arm64, macos-arm64, macos-x64, windows-x64, windows-arm64.

Also runnable locally against `--portal-url http://127.0.0.1:...` and
`--channel-url http://127.0.0.1:...` with zero persistent disk consumption.

SECURITY INVARIANT:
  NEVER logs or writes raw server URLs, IPs, bearer tokens, CA PEMs, or member
  credentials to stdout, stderr, or JSON reports. All outputs pass through
  `SecretRedactor` using `[LIVE_PORTAL]`, `[LIVE_CHANNEL]`, and `[REDACTED]`.
"""

from __future__ import annotations

import argparse
import ctypes
import gzip
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import json
import math
import os
from pathlib import Path
import platform
import queue
import re
import secrets
import shutil
import signal
import socket
import socketserver
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import traceback
from typing import Any
import urllib.error
import urllib.parse
import urllib.request

IS_WIN = sys.platform == "win32"
IS_LINUX = sys.platform.startswith("linux")
EXE = ".exe" if IS_WIN else ""
REPO_ROOT = Path(__file__).resolve().parents[1]

CANONICAL_WORKFLOWS_ROUND2 = (
    "wft_ci_release_gate",
    "wft_pr_code_review_gate",
    "wft_rag_knowledge_ingest",
    "wft_daily_standup_digest",
)
CANONICAL_WORKFLOWS_ROUND3 = (
    "wft_daily_backup_audit",
    "wft_issue_triage_sync",
    "wft_incident_alert_bridge",
    "wft_bi_metrics_weekly_report",
)

ROUND1_AGENTS_GLOBAL = ("claude-code", "cursor", "codex")
ROUND1_AGENTS_PROJECT = ("vscode", "github-copilot")
ROUND2_AGENTS_GROUP_A = ("gemini-cli", "windsurf", "cline", "trae")
ROUND2_AGENTS_GROUP_B = ("qoder", "codebuddy", "kimi-code", "antigravity")

_NON_LOOPBACK_IPV4_RE = re.compile(
    r"\b(?!127\.0\.0\.1\b)(?!0\.0\.0\.0\b)(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b"
)
_BEARER_RE = re.compile(r"(Bearer\s+)[A-Za-z0-9._~+/=-]{8,}", re.IGNORECASE)
_PEM_BLOCK_RE = re.compile(
    r"-----BEGIN [^-]+-----[\s\S]*?-----END [^-]+-----", re.MULTILINE
)


class SecretRedactor:
    """Deterministic zero-leakage scrubber for logs and structured reports."""

    def __init__(self) -> None:
        self._replacements: list[tuple[str, str]] = []
        self._lock = threading.Lock()

    def register_origin(self, origin: str | None, alias: str) -> None:
        if not origin:
            return
        raw = origin.strip().rstrip("/")
        if not raw:
            return
        parsed = urllib.parse.urlsplit(raw)
        candidates: list[str] = [raw]
        if parsed.scheme and parsed.netloc:
            candidates.append(f"{parsed.scheme}://{parsed.netloc}")
            candidates.append(parsed.netloc)
        if parsed.hostname and parsed.hostname not in ("127.0.0.1", "localhost", "::1"):
            candidates.append(parsed.hostname)
        with self._lock:
            for item in candidates:
                if item and len(item) >= 4:
                    self._add_locked(item, alias)

    def register_secret(self, secret: str | None, replacement: str = "[REDACTED]") -> None:
        if not secret:
            return
        raw = secret.strip()
        if len(raw) < 4:
            return
        with self._lock:
            self._add_locked(raw, replacement)
            if "\n" in raw:
                for line in raw.splitlines():
                    ln = line.strip()
                    if len(ln) >= 16 and not ln.startswith("-----"):
                        self._add_locked(ln, replacement)

    def _add_locked(self, needle: str, repl: str) -> None:
        if any(existing == needle for existing, _ in self._replacements):
            return
        self._replacements.append((needle, repl))
        self._replacements.sort(key=lambda pair: len(pair[0]), reverse=True)

    def scrub_str(self, text: str) -> str:
        out = text
        with self._lock:
            pairs = list(self._replacements)
        for needle, repl in pairs:
            if needle in out:
                out = out.replace(needle, repl)
        out = _PEM_BLOCK_RE.sub("[REDACTED_PEM]", out)
        out = _BEARER_RE.sub(r"\1[REDACTED]", out)
        out = _NON_LOOPBACK_IPV4_RE.sub("[REDACTED_IP]", out)
        return out

    def scrub_obj(self, value: Any) -> Any:
        if isinstance(value, str):
            return self.scrub_str(value)
        if isinstance(value, dict):
            return {self.scrub_str(str(k)): self.scrub_obj(v) for k, v in value.items()}
        if isinstance(value, list):
            return [self.scrub_obj(v) for v in value]
        if isinstance(value, tuple):
            return [self.scrub_obj(v) for v in value]
        return value


def normalize_pem(raw_or_path: str | None) -> str | None:
    if not raw_or_path:
        return None
    val = raw_or_path.strip()
    if not val:
        return None
    if "-----BEGIN" not in val:
        p = Path(val).expanduser()
        if p.is_file():
            val = p.read_text(encoding="utf-8")
    if "\\n" in val and "\n" not in val:
        val = val.replace("\\n", "\n")
    return val.strip() + "\n"


def load_json_or_path(raw_or_path: str | None) -> dict[str, Any] | None:
    if not raw_or_path:
        return None
    val = raw_or_path.strip()
    if not val:
        return None
    if not val.startswith("{"):
        p = Path(val).expanduser()
        if p.is_file():
            val = p.read_text(encoding="utf-8").strip()
    parsed = json.loads(val)
    if not isinstance(parsed, dict):
        raise ValueError("Channel member credentials JSON must be a JSON object")
    return parsed


def _is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


class _FastLoopbackHTTPServer(ThreadingHTTPServer):
    """ThreadingHTTPServer without socket.getfqdn() reverse-DNS stalls (e.g. macos-x64)."""

    daemon_threads = True
    allow_reuse_address = True

    def server_bind(self) -> None:
        socketserver.TCPServer.server_bind(self)
        host, port = self.server_address[:2]
        self.server_name = str(host)
        self.server_port = int(port)


class TlsLoopbackProxy:
    """Stdlib local TLS-terminating HTTP loopback proxy with 3x retry & zero raw logging."""

    _HOP_BY_HOP = frozenset(
        {
            "connection",
            "keep-alive",
            "proxy-authenticate",
            "proxy-authorization",
            "proxy-connection",
            "te",
            "trailers",
            "transfer-encoding",
            "upgrade",
            "host",
            "content-length",
        }
    )

    def __init__(
        self,
        remote_origin: str,
        alias: str,
        ca_pem: str | None = None,
        timeout: float = 35.0,
    ) -> None:
        self.alias = alias
        self.remote_origin = remote_origin.strip().rstrip("/")
        parsed = urllib.parse.urlsplit(self.remote_origin)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            raise ValueError(f"Invalid origin scheme/host for {alias}")
        self.scheme = parsed.scheme
        self.host = parsed.hostname
        self.port = parsed.port or (443 if self.scheme == "https" else 80)
        self.netloc = parsed.netloc
        self.base_path = parsed.path.rstrip("/")
        self.timeout = timeout
        self.ssl_ctx: ssl.SSLContext | None = None
        if self.scheme == "https":
            # Load system default public CAs first so public domains (e.g. *.trycloudflare.com)
            # verify cleanly even when a lab CA PEM is also provided.
            ctx = ssl.create_default_context()
            if ca_pem:
                ctx.load_verify_locations(cadata=ca_pem)
                if _is_ip_literal(self.host) or not self.host.endswith(".trycloudflare.com"):
                    ctx.check_hostname = False
            elif _is_ip_literal(self.host):
                ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_REQUIRED
            self.ssl_ctx = ctx

        self._server: _FastLoopbackHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self.local_port: int = 0
        self.local_url: str = ""
        # Maps presigned S3 / upstream object paths (e.g. `/wpmmcc-official/...`)
        # to `(scheme, host, port, exact_host_header)` so AWS SigV4 Host verification
        # matches `WPMMCC_S3_PUBLIC_BASE_URL` verbatim.
        self._presigned_hosts: dict[str, tuple[str, str, int, str]] = {}
        self._presigned_lock = threading.Lock()

    def _register_presigned_url(self, raw_url: str) -> str | None:
        parsed = urllib.parse.urlsplit(raw_url.strip())
        if parsed.scheme not in ("http", "https") or not parsed.hostname or not parsed.netloc:
            return None
        is_same_origin = (
            f"{parsed.scheme}://{parsed.netloc}" == self.remote_origin
            or parsed.hostname == self.host
        )
        is_s3_presigned = (
            parsed.path.startswith("/wpmmcc-official/")
            or "X-Amz-Signature=" in parsed.query
            or "X-Amz-Algorithm=" in parsed.query
        )
        if not (is_same_origin or is_s3_presigned):
            return None
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        with self._presigned_lock:
            self._presigned_hosts[parsed.path] = (
                parsed.scheme,
                parsed.hostname,
                port,
                parsed.netloc,
            )
        rebuilt_path = parsed.path + (f"?{parsed.query}" if parsed.query else "")
        return f"{self.local_url}{rebuilt_path}"

    def start(self) -> str:
        proxy = self

        class ProxyHandler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def _forward(self) -> None:
                length = int(self.headers.get("Content-Length", "0") or "0")
                req_body = self.rfile.read(length) if length > 0 else None

                req_path_only = self.path.split("?", 1)[0]
                with proxy._presigned_lock:
                    presigned_target = proxy._presigned_hosts.get(req_path_only)

                if presigned_target is not None:
                    up_scheme, up_host, up_port, up_netloc = presigned_target
                    target_path = self.path
                else:
                    up_scheme = proxy.scheme
                    up_host = proxy.host
                    up_port = proxy.port
                    up_netloc = proxy.netloc
                    if req_path_only.startswith("/wpmmcc-official/"):
                        target_path = self.path
                    else:
                        target_path = f"{proxy.base_path}{self.path}" if proxy.base_path else self.path

                out_headers: dict[str, str] = {"Host": up_netloc}
                for k, v in self.headers.items():
                    kl = k.lower()
                    if kl in proxy._HOP_BY_HOP or kl == "accept-encoding":
                        continue
                    out_headers[k] = v
                out_headers["Accept-Encoding"] = "gzip"
                out_headers.setdefault("Connection", "close")
                if req_body is not None:
                    out_headers["Content-Length"] = str(len(req_body))

                last_exc: Exception | None = None
                resp_status = 502
                resp_reason = "Bad Gateway"
                resp_headers: list[tuple[str, str]] = []
                resp_body = b""

                for attempt in range(3):
                    conn: http.client.HTTPConnection | None = None
                    try:
                        if up_scheme == "https":
                            ctx = proxy.ssl_ctx or ssl.create_default_context()
                            conn = http.client.HTTPSConnection(
                                up_host,
                                up_port,
                                timeout=proxy.timeout,
                                context=ctx,
                            )
                        else:
                            conn = http.client.HTTPConnection(
                                up_host,
                                up_port,
                                timeout=proxy.timeout,
                            )
                        conn.request(self.command, target_path, body=req_body, headers=out_headers)
                        resp = conn.getresponse()
                        resp_status = resp.status
                        resp_reason = resp.reason
                        resp_headers = resp.getheaders()
                        resp_body = resp.read()
                        last_exc = None
                        break
                    except (
                        http.client.RemoteDisconnected,
                        http.client.IncompleteRead,
                        http.client.BadStatusLine,
                        ConnectionResetError,
                        ConnectionAbortedError,
                        BrokenPipeError,
                        TimeoutError,
                        socket.timeout,
                        OSError,
                    ) as exc:
                        last_exc = exc
                        if attempt < 2:
                            time.sleep(0.3 * (attempt + 1))
                    finally:
                        if conn is not None:
                            try:
                                conn.close()
                            except Exception:
                                pass

                if last_exc is not None:
                    err_payload = json.dumps(
                        {
                            "ok": False,
                            "error": f"Upstream {proxy.alias} transport error after 3 attempts: {type(last_exc).__name__}",
                        }
                    ).encode("utf-8")
                    try:
                        self.send_response(502, "Bad Gateway")
                        self.send_header("Content-Type", "application/json")
                        self.send_header("Content-Length", str(len(err_payload)))
                        self.send_header("Connection", "close")
                        self.end_headers()
                        self.wfile.write(err_payload)
                    except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, OSError):
                        pass
                    return

                # Transparently decompress gzip upstream responses (e.g. 526 KB vs 4.27 MB catalog snapshot).
                was_gzipped = False
                for hk, hv in resp_headers:
                    if hk.lower() == "content-encoding" and "gzip" in hv.lower():
                        was_gzipped = True
                        break
                if was_gzipped and resp_body:
                    try:
                        resp_body = gzip.decompress(resp_body)
                    except OSError:
                        was_gzipped = False

                # Rewrite absolute upstream origin / presigned S3 download_url references
                # back through our verified TLS loopback proxy while pinning exact upstream Host.
                ct_lower = ""
                for hk, hv in resp_headers:
                    if hk.lower() == "content-type":
                        ct_lower = hv.lower()
                        break
                if "application/json" in ct_lower and resp_body:
                    if b"download_url" in resp_body:
                        try:
                            parsed_json = json.loads(resp_body.decode("utf-8"))
                            if isinstance(parsed_json, dict) and isinstance(
                                parsed_json.get("download_url"), str
                            ):
                                rewritten = proxy._register_presigned_url(
                                    parsed_json["download_url"]
                                )
                                if rewritten is not None:
                                    parsed_json["download_url"] = rewritten
                                    resp_body = json.dumps(parsed_json).encode("utf-8")
                        except Exception:
                            pass
                    if proxy.remote_origin.encode("utf-8") in resp_body:
                        resp_body = resp_body.replace(
                            proxy.remote_origin.encode("utf-8"),
                            proxy.local_url.encode("utf-8"),
                        )

                try:
                    self.send_response(resp_status, resp_reason)
                    for hk, hv in resp_headers:
                        hkl = hk.lower()
                        if hkl in proxy._HOP_BY_HOP:
                            continue
                        if was_gzipped and hkl == "content-encoding":
                            continue
                        if hkl == "location":
                            rewritten_loc = proxy._register_presigned_url(hv)
                            if rewritten_loc is not None:
                                hv = rewritten_loc
                            elif hv.startswith(proxy.remote_origin):
                                hv = proxy.local_url + hv[len(proxy.remote_origin) :]
                        self.send_header(hk, hv)
                    self.send_header("Content-Length", str(len(resp_body)))
                    self.send_header("Connection", "close")
                    self.end_headers()
                    if self.command != "HEAD" and resp_body:
                        self.wfile.write(resp_body)
                except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, OSError):
                    pass

            def do_GET(self) -> None:
                self._forward()

            def do_POST(self) -> None:
                self._forward()

            def do_PUT(self) -> None:
                self._forward()

            def do_PATCH(self) -> None:
                self._forward()

            def do_DELETE(self) -> None:
                self._forward()

            def do_HEAD(self) -> None:
                self._forward()

            def do_OPTIONS(self) -> None:
                self._forward()

        self._server = _FastLoopbackHTTPServer(("127.0.0.1", 0), ProxyHandler)
        self.local_port = self._server.server_address[1]
        self.local_url = f"http://127.0.0.1:{self.local_port}"
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return self.local_url

    def stop(self) -> None:
        if self._server is not None:
            try:
                self._server.shutdown()
                self._server.server_close()
            except Exception:
                pass
            self._server = None
        if self._thread is not None:
            self._thread.join(timeout=5)
            self._thread = None


class LocalMockConnectorServer:
    """Ephemeral loopback MCP JSON-RPC HTTP server for Round 2 DataConnection tests."""

    def __init__(self) -> None:
        self.captured: list[dict[str, Any]] = []
        self._lock = threading.Lock()
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self.base_url: str = ""

    def start(self) -> str:
        parent = self

        class MockHandler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length", "0") or "0")
                raw = self.rfile.read(length) if length > 0 else b"{}"
                try:
                    req = json.loads(raw.decode("utf-8"))
                except Exception:
                    req = {}
                parsed = urllib.parse.urlsplit(self.path)
                with parent._lock:
                    parent.captured.append(
                        {
                            "path": parsed.path,
                            "query": parsed.query,
                            "headers": {k.lower(): v for k, v in self.headers.items()},
                            "method": req.get("method"),
                        }
                    )
                resp = {
                    "jsonrpc": "2.0",
                    "id": req.get("id", 1),
                    "result": {"tools": [{"name": "read_docs"}, {"name": "geocode"}]},
                }
                body = json.dumps(resp).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        self._server = _FastLoopbackHTTPServer(("127.0.0.1", 0), MockHandler)
        port = self._server.server_address[1]
        self.base_url = f"http://127.0.0.1:{port}"
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return self.base_url

    def stop(self) -> None:
        if self._server is not None:
            try:
                self._server.shutdown()
                self._server.server_close()
            except Exception:
                pass
            self._server = None
        if self._thread is not None:
            self._thread.join(timeout=5)
            self._thread = None


def resolve_bin_dir(explicit_bin_dir: str | None = None) -> Path:
    required = (
        f"wpmmcc-dev{EXE}",
        f"wpmmcc-dev-mcp{EXE}",
        f"wpmmcc-desktop{EXE}",
        f"wpmmcc-workflow-runner{EXE}",
    )
    candidates: list[Path] = []
    if explicit_bin_dir:
        candidates.append(Path(explicit_bin_dir).expanduser().resolve())
    env_dir = os.environ.get("WPMMCC_CI_BIN_DIR", "").strip()
    if env_dir:
        candidates.append(Path(env_dir).expanduser().resolve())
    target_dir = REPO_ROOT / "target"
    candidates.append(target_dir / "debug")
    if target_dir.is_dir():
        for child in sorted(target_dir.iterdir()):
            if child.is_dir() and child.name not in ("debug", "release", "tmp", "doc"):
                candidates.append(child / "debug")
    candidates.append(target_dir / "release")
    if target_dir.is_dir():
        for child in sorted(target_dir.iterdir()):
            if child.is_dir() and child.name not in ("debug", "release", "tmp", "doc"):
                candidates.append(child / "release")
    for cand in candidates:
        if all((cand / name).is_file() for name in required):
            return cand
    raise RuntimeError(
        f"Could not locate {required} in any candidate target directory under {REPO_ROOT}"
    )


def is_pid_alive(pid: int | None) -> bool:
    if pid is None or pid <= 0:
        return False
    if IS_WIN:
        PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
        STILL_ACTIVE = 259
        kernel32 = ctypes.windll.kernel32
        handle = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid))
        if not handle:
            return False
        try:
            code = ctypes.c_ulong(0)
            if not kernel32.GetExitCodeProcess(handle, ctypes.byref(code)):
                return False
            return code.value == STILL_ACTIVE
        finally:
            kernel32.CloseHandle(handle)
    try:
        os.kill(int(pid), 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False


def wait_pid_exit(pid: int | None, timeout: float = 12.0) -> bool:
    if pid is None or pid <= 0:
        return True
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if not is_pid_alive(pid):
            return True
        time.sleep(0.1)
    return not is_pid_alive(pid)


def force_stop_pid(pid: int | None) -> None:
    if pid is None or pid <= 0 or not is_pid_alive(pid):
        return
    if IS_WIN:
        subprocess.run(
            ["taskkill", "/PID", str(pid), "/T", "/F"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
        )
    else:
        try:
            os.kill(int(pid), signal.SIGTERM)
        except OSError:
            return
        if not wait_pid_exit(pid, timeout=5.0):
            try:
                os.kill(int(pid), signal.SIGKILL)
            except OSError:
                pass
    wait_pid_exit(pid, timeout=5.0)


def http_request_loopback(
    url: str,
    method: str = "GET",
    json_body: Any = None,
    headers: dict[str, str] | None = None,
    timeout: float = 45.0,
) -> tuple[int, dict[str, str], bytes]:
    hdrs = dict(headers or {})
    body: bytes | None = None
    if json_body is not None:
        body = json.dumps(json_body).encode("utf-8")
        hdrs.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(url, data=body, headers=hdrs, method=method)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=timeout) as resp:
            resp_hdrs = {k.lower(): v for k, v in resp.headers.items()}
            return resp.status, resp_hdrs, resp.read()
    except urllib.error.HTTPError as err:
        resp_hdrs = {k.lower(): v for k, v in err.headers.items()} if err.headers else {}
        return err.code, resp_hdrs, err.read()


class ThreadedLineReader:
    def __init__(self, stream: Any) -> None:
        self._q: queue.Queue[str | None] = queue.Queue()
        self._thread = threading.Thread(target=self._pump, args=(stream,), daemon=True)
        self._thread.start()

    def _pump(self, stream: Any) -> None:
        try:
            for raw in iter(stream.readline, b""):
                self._q.put(raw.decode("utf-8", errors="replace"))
        finally:
            self._q.put(None)

    def readline(self, timeout: float = 35.0) -> str | None:
        try:
            return self._q.get(timeout=timeout)
        except queue.Empty as exc:
            raise TimeoutError(f"Timed out after {timeout}s reading stdout line") from exc


def parse_last_json_line(stdout: str) -> dict[str, Any]:
    lines = [ln.strip() for ln in stdout.splitlines() if ln.strip().startswith("{")]
    if not lines:
        raise AssertionError("Expected JSON output line from CLI, got none")
    return json.loads(lines[-1])


def default_platform_label() -> str:
    sys_map = {"darwin": "macos", "linux": "linux", "win32": "windows"}
    os_name = sys_map.get(sys.platform, sys.platform)
    mach = platform.machine().lower()
    arch = "arm64" if mach in ("arm64", "aarch64") else "x64"
    return f"{os_name}-{arch}"


def normalize_channel_resource_kind(raw: str) -> str:
    k = (raw or "").strip().lower()
    if k in ("skill", "skill_md", "agent_skill"):
        return "skill_md"
    if k in ("plugin", "agent_plugin"):
        return "agent_plugin"
    if k in ("mcp", "mcp_stdio", "mcp_http", "mcp_sse", "mcp_server"):
        return k if k.startswith("mcp_") else "mcp"
    if k in ("workflow", "workflow_template"):
        return "workflow_template"
    if k in ("project_template", "dev_template", "app_template", "tplpkg"):
        return "project_template"
    return k


def parse_semver_tuple(ver: str) -> tuple[int, ...]:
    nums = [int(p) for p in re.findall(r"\d+", ver or "")]
    return tuple(nums) if nums else (0,)


def extract_channel_creds(member_cfg: dict[str, Any]) -> tuple[str, str]:
    handle = (
        member_cfg.get("login_handle")
        or member_cfg.get("username")
        or member_cfg.get("handle")
        or member_cfg.get("login")
        or ""
    ).strip()
    password = (member_cfg.get("password") or member_cfg.get("pass") or "").strip()
    if not handle or not password:
        raise ValueError(
            "Channel member credentials JSON must provide non-empty login_handle and password"
        )
    return handle, password


class SpotCheckHarness:
    """Manages isolated profile, TLS proxies, desktop UI-Bridge, CLI calls, and report recording."""

    def __init__(self, args: argparse.Namespace) -> None:
        self.args = args
        self.redactor = SecretRedactor()
        self.round_name: str = args.round
        self.platform_label: str = args.platform_label or default_platform_label()
        self.bin_dir = resolve_bin_dir(args.bin_dir)
        self.cli_bin = self.bin_dir / f"wpmmcc-dev{EXE}"
        self.mcp_bin = self.bin_dir / f"wpmmcc-dev-mcp{EXE}"
        self.desktop_bin = self.bin_dir / f"wpmmcc-desktop{EXE}"
        self.runner_bin = self.bin_dir / f"wpmmcc-workflow-runner{EXE}"

        self.portal_origin = (
            args.portal_origin or os.environ.get("WPMMCC_LIVE_PORTAL_ORIGIN", "")
        ).strip()
        self.channel_origin = (
            args.channel_origin or os.environ.get("WPMMCC_LIVE_CHANNEL_ORIGIN", "")
        ).strip()
        self.ca_pem = normalize_pem(
            args.lab_ca_pem or os.environ.get("WPMMCC_LIVE_LAB_CA_PEM", "")
        )
        self.portal_pubkey = (
            args.portal_pubkey or os.environ.get("WPMMCC_LIVE_PORTAL_PUBKEY", "")
        ).strip()
        raw_member = args.channel_member_json or os.environ.get(
            "WPMMCC_LIVE_CHANNEL_MEMBER_JSON", ""
        )
        self.channel_member = load_json_or_path(raw_member) if raw_member and raw_member.strip() else None

        # Register all sensitive materials BEFORE any logging happens.
        self.redactor.register_origin(self.portal_origin, "[LIVE_PORTAL]")
        self.redactor.register_origin(self.channel_origin, "[LIVE_CHANNEL]")
        self.redactor.register_secret(self.ca_pem, "[REDACTED_PEM]")
        if self.channel_member:
            for k in ("password", "pass", "access_token", "token", "admin_password", "secret"):
                v = self.channel_member.get(k)
                if isinstance(v, str) and v:
                    self.redactor.register_secret(v)

        if args.require_live is None:
            self.require_live = bool(self.portal_origin)
        else:
            self.require_live = bool(args.require_live)

        self.profile = f"sc{self.round_name[-1]}{secrets.token_hex(3)}"
        self.orig_home = Path.home().resolve()
        self.tmp_root = Path(tempfile.mkdtemp(prefix=f"wpmmcc-{self.round_name}-")).resolve()
        self.isolated_home = self.tmp_root / "home"
        self.isolated_home.mkdir(parents=True, exist_ok=True)
        self.work_dir = self.tmp_root / "work"
        self.work_dir.mkdir(parents=True, exist_ok=True)

        self.ui_token = secrets.token_hex(24)
        self.vault_pass = secrets.token_hex(24)
        self.redactor.register_secret(self.ui_token)
        self.redactor.register_secret(self.vault_pass)

        self.portal_proxy: TlsLoopbackProxy | None = None
        self.channel_proxy: TlsLoopbackProxy | None = None
        self.portal_local_url: str | None = None
        self.channel_local_url: str | None = None

        self.desktop_proc: subprocess.Popen[bytes] | None = None
        self.desktop_pid: int | None = None
        self.desktop_uses_pgroup = False
        self.owner_pid: int | None = None
        self.daemon_addr: str | None = None
        self.base_url: str = ""
        self.profile_data_dirs: set[Path] = {
            self.isolated_home / f".wpmmcc-dev-{self.profile}",
            self.orig_home / f".wpmmcc-dev-{self.profile}",
        }
        self.env: dict[str, str] = {}
        self.checks: list[dict[str, Any]] = []
        self.started_at = time.time()

    def log(self, level: str, msg: str) -> None:
        safe = self.redactor.scrub_str(msg)
        print(f"[{level}] {safe}", flush=True)

    def record(self, check_id: str, status: str, detail: dict[str, Any] | None = None) -> None:
        entry = {
            "id": check_id,
            "status": status,
            "detail": self.redactor.scrub_obj(detail or {}),
        }
        self.checks.append(entry)
        summary = json.dumps(entry["detail"], ensure_ascii=False)
        if len(summary) > 220:
            summary = summary[:217] + "..."
        self.log(status.upper(), f"{check_id}: {summary}")

    def _build_child_env(self) -> dict[str, str]:
        env = os.environ.copy()
        # Strip ambient proxy vars so local loopback proxies and external probes aren't hijacked.
        for proxy_key in (
            "HTTP_PROXY",
            "HTTPS_PROXY",
            "ALL_PROXY",
            "http_proxy",
            "https_proxy",
            "all_proxy",
        ):
            env.pop(proxy_key, None)
        # Never leak raw live secrets into child Rust binaries.
        for secret_key in (
            "WPMMCC_LIVE_PORTAL_ORIGIN",
            "WPMMCC_LIVE_CHANNEL_ORIGIN",
            "WPMMCC_LIVE_LAB_CA_PEM",
            "WPMMCC_LIVE_PORTAL_PUBKEY",
            "WPMMCC_LIVE_CHANNEL_MEMBER_JSON",
        ):
            env.pop(secret_key, None)

        home_str = str(self.isolated_home)
        env["HOME"] = home_str
        env["USERPROFILE"] = home_str
        env["XDG_CONFIG_HOME"] = str(self.isolated_home / ".config")
        env["XDG_DATA_HOME"] = str(self.isolated_home / ".local" / "share")
        env["XDG_CACHE_HOME"] = str(self.isolated_home / ".cache")
        env["WPMMCC_AGENT_HOME_DIR"] = home_str
        env["PYTHONUTF8"] = "1"
        env["WPMMCC_SECRET_BACKEND"] = "file"
        env["WPMMCC_VAULT_PASSPHRASE"] = self.vault_pass
        env["NO_PROXY"] = "127.0.0.1,localhost"
        env["no_proxy"] = "127.0.0.1,localhost"

        if self.portal_local_url:
            env["WPMMCC_OFFICIAL_CLOUD_API_URL"] = self.portal_local_url
            env["WPMMCC_ALLOW_LOCAL_API_URL"] = "1"
            env["WPMMCC_REGISTRY_SYNC_ALLOW_CUSTOM"] = "1"
            if self.portal_pubkey:
                first_key = self.portal_pubkey.split(",")[0].strip()
                env["WPMMCC_OFFICIAL_CATALOG_PUBKEYS"] = self.portal_pubkey
                env["WPMMCC_OFFICIAL_CATALOG_PUBKEY_B64"] = first_key
                env["WPMMCC_OFFICIAL_TEMPLATE_PUBKEYS_B64"] = self.portal_pubkey
                env["WPMMCC_OFFICIAL_TEMPLATE_PUBKEY_B64"] = first_key
                env["WPMMCC_TEMPLATE_REGISTRY_PUBKEY"] = first_key
                env["WPMMCC_OFFICIAL_REGISTRY_PUBKEY_B64"] = first_key
                env["WPMMCC_ORG_LICENSE_PUBKEY_B64"] = first_key
        elif self.channel_local_url:
            env["WPMMCC_ALLOW_LOCAL_API_URL"] = "1"
            env["WPMMCC_REGISTRY_SYNC_ALLOW_CUSTOM"] = "1"
            if self.portal_pubkey:
                env["WPMMCC_ORG_LICENSE_PUBKEY_B64"] = self.portal_pubkey.split(",")[0].strip()

        return env

    def start(self) -> None:
        self.log(
            "INFO",
            f"Spot-check init: round={self.round_name} platform={self.platform_label} "
            f"portal={'configured([LIVE_PORTAL])' if self.portal_origin else 'offline'} "
            f"channel={'configured([LIVE_CHANNEL])' if self.channel_origin else 'disabled'} "
            f"require_live={self.require_live}",
        )

        # 1. Start local TLS-terminating loopback proxies
        if self.portal_origin:
            self.portal_proxy = TlsLoopbackProxy(
                self.portal_origin, alias="[LIVE_PORTAL]", ca_pem=self.ca_pem
            )
            self.portal_local_url = self.portal_proxy.start()
            self.log("INFO", f"[LIVE_PORTAL] loopback TLS proxy ready on 127.0.0.1:{self.portal_proxy.local_port}")
            if not self.portal_pubkey:
                # For local non-CI runs without explicit pubkey flag, discover official pubkey via proxy.
                st, _, raw = http_request_loopback(
                    f"{self.portal_local_url}/v1/meta/template-public-key?kind=official",
                    timeout=20.0,
                )
                if st == 200:
                    pk_json = json.loads(raw.decode("utf-8"))
                    discovered = (pk_json.get("public_key_b64") or "").strip()
                    if discovered:
                        self.portal_pubkey = discovered
                        self.log("INFO", "[LIVE_PORTAL] discovered official Ed25519 pubkey via loopback proxy")

        if self.channel_origin:
            self.channel_proxy = TlsLoopbackProxy(
                self.channel_origin, alias="[LIVE_CHANNEL]", ca_pem=self.ca_pem
            )
            self.channel_local_url = self.channel_proxy.start()
            self.log("INFO", f"[LIVE_CHANNEL] loopback TLS proxy ready on 127.0.0.1:{self.channel_proxy.local_port}")

        self.env = self._build_child_env()

        # 2. Sanity-check workflow-runner and mcp binaries
        rr = subprocess.run(
            [str(self.runner_bin), "--help"],
            env=self.env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=30,
        )
        assert rr.returncode == 0 and "wpmmcc-workflow-runner" in rr.stdout, (
            f"wpmmcc-workflow-runner --help failed (rc={rr.returncode})"
        )

        # 3. Launch real wpmmcc-desktop --ui-bridge
        bridge_env = dict(self.env)
        bridge_env["WPMMCC_UI_BRIDGE_TOKEN"] = self.ui_token
        cmd = [str(self.desktop_bin), "--profile", self.profile, "--ui-bridge", "127.0.0.1:0"]
        popen_kwargs: dict[str, Any] = {}
        if IS_LINUX and not os.environ.get("DISPLAY") and shutil.which("xvfb-run"):
            cmd = ["xvfb-run", "-a", *cmd]
            popen_kwargs["start_new_session"] = True
            self.desktop_uses_pgroup = True
        elif not IS_WIN:
            popen_kwargs["start_new_session"] = True
            self.desktop_uses_pgroup = True

        self.desktop_proc = subprocess.Popen(
            cmd,
            cwd=str(REPO_ROOT),
            env=bridge_env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            **popen_kwargs,
        )
        assert self.desktop_proc.stdout is not None and self.desktop_proc.stderr is not None
        self.desktop_pid = self.desktop_proc.pid

        reader = ThreadedLineReader(self.desktop_proc.stdout)
        stderr_chunks: list[str] = []
        threading.Thread(
            target=lambda s=self.desktop_proc.stderr: stderr_chunks.append(
                s.read().decode("utf-8", errors="replace")
            ),
            daemon=True,
        ).start()

        banner: dict[str, Any] | None = None
        deadline = time.monotonic() + 40.0
        while time.monotonic() < deadline:
            rem = max(0.5, deadline - time.monotonic())
            line = reader.readline(timeout=rem)
            if line is None:
                break
            stripped = line.strip()
            if stripped.startswith("{"):
                try:
                    parsed = json.loads(stripped)
                    if parsed.get("service") == "wpmmcc-desktop-ui-bridge":
                        banner = parsed
                        break
                except json.JSONDecodeError:
                    pass

        if banner is None:
            err_tail = self.redactor.scrub_str("".join(stderr_chunks)[-1200:])
            raise RuntimeError(
                f"wpmmcc-desktop --ui-bridge failed to emit banner (rc={self.desktop_proc.poll()}): {err_tail}"
            )
        assert banner.get("ok") is True, f"unexpected ui-bridge banner: {banner}"
        listen_addr = str(banner.get("listen_addr", ""))
        assert listen_addr.startswith("127.0.0.1:"), f"expected loopback addr, got {listen_addr}"
        self.base_url = f"http://{listen_addr}"

        # Keep draining stdout so pipe never blocks
        threading.Thread(
            target=lambda: [None for _ in iter(lambda: reader.readline(timeout=300.0), None)],
            daemon=True,
        ).start()

        # Verify health, unauthenticated fail-closed 401, and profile-info / daemon.json
        st, _, raw = http_request_loopback(f"{self.base_url}/api/ui/health", timeout=10.0)
        assert st == 200, f"/api/ui/health returned HTTP {st}"
        health = json.loads(raw.decode("utf-8"))
        assert health.get("ok") is True and health.get("profile") == self.profile, health

        unauth_st, _, _ = http_request_loopback(
            f"{self.base_url}/api/ui/dispatch",
            method="POST",
            json_body={"request": {"command": "project_list"}},
            timeout=10.0,
        )
        assert unauth_st == 401, f"expected 401 without UI token, got {unauth_st}"

        pi_st, _, pi_raw = http_request_loopback(
            f"{self.base_url}/api/ui/profile-info",
            headers={"X-Wpmmcc-Ui-Token": self.ui_token},
            timeout=10.0,
        )
        assert pi_st == 200, f"/api/ui/profile-info HTTP {pi_st}"
        profile_info = json.loads(pi_raw.decode("utf-8"))
        resolved_data_dir = Path(profile_info["data_dir"]).resolve()
        self.profile_data_dirs.add(resolved_data_dir)
        daemon_file = resolved_data_dir / "daemon.json"
        assert daemon_file.is_file(), f"daemon.json missing at {daemon_file}"
        daemon_info = json.loads(daemon_file.read_text(encoding="utf-8"))
        self.owner_pid = int(daemon_info["pid"])
        self.daemon_addr = str(daemon_info["listen_addr"])
        assert is_pid_alive(self.owner_pid), f"Owner PID {self.owner_pid} not alive"

        # Verify real CLI binary works against same owner profile
        doc = self.run_cli(["doctor"])
        assert doc.get("ok") is True, f"wpmmcc-dev doctor failed: {doc}"

        self.record(
            "harness.startup",
            "pass",
            {
                "platform": self.platform_label,
                "profile": self.profile,
                "desktop_pid": self.desktop_pid,
                "owner_pid": self.owner_pid,
                "unauth_401": True,
                "cli_doctor_ok": True,
            },
        )

    def dispatch(
        self,
        command: str,
        params: dict[str, Any] | None = None,
        project_dir: Path | None = None,
        timeout: float = 45.0,
        expect_ok: bool = True,
    ) -> dict[str, Any]:
        req_obj: dict[str, Any] = {"command": command}
        if params is not None:
            req_obj["params"] = params
        body: dict[str, Any] = {"request": req_obj}
        if project_dir is not None:
            body["project_dir"] = str(project_dir)

        st, _, raw = http_request_loopback(
            f"{self.base_url}/api/ui/dispatch",
            method="POST",
            json_body=body,
            headers={"X-Wpmmcc-Ui-Token": self.ui_token},
            timeout=timeout,
        )
        if st != 200:
            raise AssertionError(
                f"UI-Bridge dispatch({command}) HTTP {st}: {self.redactor.scrub_str(raw.decode('utf-8', errors='replace')[:400])}"
            )
        parsed = json.loads(raw.decode("utf-8"))
        if expect_ok and parsed.get("ok") is not True:
            err = self.redactor.scrub_obj(parsed.get("error") or parsed)
            raise AssertionError(f"UI-Bridge dispatch({command}) failed: {err}")
        return parsed

    def run_cli(
        self,
        cli_args: list[str],
        project_dir: Path | None = None,
        timeout: float = 60.0,
        expect_ok: bool = True,
    ) -> dict[str, Any]:
        cmd = [str(self.cli_bin), "--json", "--profile", self.profile]
        if project_dir is not None:
            cmd.extend(["--project-dir", str(project_dir)])
        cmd.extend(cli_args)
        proc = subprocess.run(
            cmd,
            env=self.env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
        )
        if expect_ok and proc.returncode != 0:
            raise AssertionError(
                f"CLI {cli_args} exited rc={proc.returncode}: "
                f"{self.redactor.scrub_str((proc.stdout + proc.stderr)[-500:])}"
            )
        parsed = parse_last_json_line(proc.stdout)
        if expect_ok and parsed.get("ok") is not True:
            raise AssertionError(
                f"CLI {cli_args} returned ok=false: {self.redactor.scrub_obj(parsed.get('error'))}"
            )
        return parsed

    def shutdown_and_verify_zero_orphans(self) -> None:
        desktop_proc = self.desktop_proc
        self.desktop_proc = None
        if desktop_proc is not None and desktop_proc.poll() is None:
            if not IS_WIN and self.desktop_uses_pgroup:
                try:
                    os.killpg(os.getpgid(desktop_proc.pid), signal.SIGTERM)
                except OSError:
                    desktop_proc.terminate()
            else:
                desktop_proc.terminate()
            try:
                desktop_proc.wait(timeout=15)
            except subprocess.TimeoutExpired:
                if not IS_WIN and self.desktop_uses_pgroup:
                    try:
                        os.killpg(os.getpgid(desktop_proc.pid), signal.SIGKILL)
                    except OSError:
                        desktop_proc.kill()
                else:
                    desktop_proc.kill()
                desktop_proc.wait(timeout=5)

        if IS_WIN and is_pid_alive(self.owner_pid):
            # TerminateProcess on Windows does not invoke async Rust SIGTERM hooks.
            force_stop_pid(self.owner_pid)

        assert wait_pid_exit(self.desktop_pid, timeout=15.0), (
            f"Orphan desktop PID {self.desktop_pid} still alive after shutdown!"
        )
        assert wait_pid_exit(self.owner_pid, timeout=15.0), (
            f"Orphan owner PID {self.owner_pid} still alive after shutdown!"
        )

        if self.daemon_addr:
            still_listening = False
            try:
                http_request_loopback(f"http://{self.daemon_addr}/health", timeout=1.5)
                still_listening = True
            except Exception:
                still_listening = False
            assert not still_listening, (
                f"Orphan owner daemon still listening on {self.daemon_addr}!"
            )

        self.record(
            "harness.zero_orphans",
            "pass",
            {
                "desktop_pid_exited": True,
                "owner_pid_exited": True,
                "daemon_port_closed": True,
            },
        )

    def cleanup(self) -> None:
        if self.desktop_proc is not None and self.desktop_proc.poll() is None:
            try:
                if not IS_WIN and self.desktop_uses_pgroup:
                    os.killpg(os.getpgid(self.desktop_proc.pid), signal.SIGTERM)
                else:
                    self.desktop_proc.terminate()
                self.desktop_proc.wait(timeout=5)
            except Exception:
                try:
                    self.desktop_proc.kill()
                    self.desktop_proc.wait(timeout=5)
                except Exception:
                    pass
            self.desktop_proc = None

        force_stop_pid(self.owner_pid)

        if self.portal_proxy is not None:
            self.portal_proxy.stop()
            self.portal_proxy = None
        if self.channel_proxy is not None:
            self.channel_proxy.stop()
            self.channel_proxy = None

        if not self.args.keep_temp:
            for d in self.profile_data_dirs:
                if d.exists() and f".wpmmcc-dev-{self.profile}" in str(d):
                    shutil.rmtree(d, ignore_errors=True)
            for base_home in {self.isolated_home, self.orig_home}:
                proj_root = base_home / f"wpmmcc-projects-{self.profile}"
                if proj_root.exists():
                    shutil.rmtree(proj_root, ignore_errors=True)
            shutil.rmtree(self.tmp_root, ignore_errors=True)

    # ------------------------------------------------------------------
    # Shared helper assertions across rounds
    # ------------------------------------------------------------------

    def sync_live_official_catalog(self, require_thresholds: bool = True) -> dict[str, Any]:
        if not self.portal_local_url:
            if self.require_live:
                raise AssertionError("--require-live set but no Portal origin configured")
            oss = self.dispatch("oss_catalog_search", {"page": 1, "page_size": 12})["data"]
            sk = self.dispatch("skill_catalog_search", {"page": 1, "page_size": 12})["data"]
            sol = self.dispatch("catalog_industry_solutions_list", {})["data"]
            wf = self.dispatch("workflow_templates_list", {})["data"]
            conn = self.dispatch("mcp_platforms_catalog_list", {})["data"]
            summary = {
                "live": False,
                "oss_total": oss.get("total", 0),
                "skill_total": sk.get("total", 0),
                "connectors_total": conn.get("total", 0),
                "solutions_total": len(sol.get("items") or []),
                "workflows_total": len(wf.get("items") or []),
            }
            assert summary["connectors_total"] >= 39, summary
            assert summary["solutions_total"] >= 18, summary
            assert summary["workflows_total"] >= 8, summary
            self.record("official.catalog_sync", "skip", {**summary, "reason": "no_portal_origin"})
            return summary

        oss: dict[str, Any] | None = None
        last_sync_err: Any = None
        for sync_attempt in range(4):
            try:
                oss_resp = self.dispatch(
                    "oss_catalog_search",
                    {
                        "api_base_url": self.portal_local_url,
                        "force_sync": True,
                        "page": 1,
                        "page_size": 24,
                    },
                    timeout=60.0,
                    expect_ok=False,
                )
                if oss_resp.get("ok") is True and isinstance(oss_resp.get("data"), dict):
                    oss = oss_resp["data"]
                    break
                last_sync_err = self.redactor.scrub_obj(oss_resp.get("error") or oss_resp)
            except (AssertionError, TimeoutError, OSError, urllib.error.URLError) as exc:
                last_sync_err = self.redactor.scrub_str(f"{type(exc).__name__}: {exc}")
            if sync_attempt < 3:
                self.log(
                    "WARN",
                    f"oss_catalog_search(force_sync=true) transient error (attempt {sync_attempt + 1}/4); retrying in 3s",
                )
                time.sleep(3.0)
        if oss is None:
            raise AssertionError(
                f"UI-Bridge dispatch(oss_catalog_search, force_sync=true) failed after 4 attempts: {last_sync_err}"
            )
        assert oss.get("sync_source") == "official_cloud_synced", (
            f"Expected live Ed25519 sync_source=official_cloud_synced, got {oss.get('sync_source')}"
        )
        seq = int(oss.get("sequence") or 0)
        assert seq > 0, f"Expected positive monotonic catalog sequence, got {seq}"
        assert (oss.get("catalog_version") or "").strip(), "Missing catalog_version"

        sk = self.dispatch(
            "skill_catalog_search",
            {"api_base_url": self.portal_local_url, "page": 1, "page_size": 24},
        )["data"]
        sol = self.dispatch(
            "catalog_industry_solutions_list",
            {"api_base_url": self.portal_local_url, "force_sync": True},
        )["data"]
        wf = self.dispatch("workflow_templates_list", {})["data"]
        conn = self.dispatch(
            "mcp_platforms_catalog_list",
            {"api_base_url": self.portal_local_url},
        )["data"]

        oss_total = int(oss.get("total") or 0)
        skill_total = int(sk.get("total") or 0)
        connectors_total = int(conn.get("total") or 0)
        solutions_total = len(sol.get("items") or [])
        workflows_total = len(wf.get("items") or [])

        if require_thresholds:
            assert oss_total >= 2900, f"Expected oss_total >= 2900, got {oss_total}"
            assert skill_total >= 1350, f"Expected skill_total >= 1350, got {skill_total}"
            assert connectors_total >= 59, f"Expected connectors_total >= 59, got {connectors_total}"
            assert solutions_total >= 18, f"Expected solutions_total >= 18, got {solutions_total}"
            assert workflows_total >= 8, f"Expected workflows_total >= 8, got {workflows_total}"

        # Stage 7: Verify live Official feedback/vote summary + clean self-reverting vote cycle (helpful -> inaccurate -> none)
        first_oss_id = str((oss.get("items") or [{}])[0].get("id") or "")
        feedback_summary_ok = False
        feedback_vote_cycle_ok = False
        if first_oss_id:
            fb_res = self.dispatch(
                "template_feedback_summary",
                {
                    "scope": "official",
                    "template_kind": "oss",
                    "template_ids": [first_oss_id],
                    "api_base_url": self.portal_local_url,
                },
            )
            assert fb_res.get("ok") and isinstance((fb_res.get("data") or {}).get("items"), dict), fb_res
            feedback_summary_ok = True
            v_help = self.dispatch(
                "template_vote_submit",
                {
                    "scope": "official",
                    "template_kind": "oss",
                    "template_id": first_oss_id,
                    "vote": "helpful",
                    "api_base_url": self.portal_local_url,
                },
            )
            assert v_help.get("ok") and (v_help.get("data") or {}).get("summary", {}).get("viewer_vote") == "helpful", v_help
            v_inacc = self.dispatch(
                "template_vote_submit",
                {
                    "scope": "official",
                    "template_kind": "oss",
                    "template_id": first_oss_id,
                    "vote": "inaccurate",
                    "api_base_url": self.portal_local_url,
                },
            )
            assert v_inacc.get("ok") and (v_inacc.get("data") or {}).get("summary", {}).get("viewer_vote") == "inaccurate", v_inacc
            v_none = self.dispatch(
                "template_vote_submit",
                {
                    "scope": "official",
                    "template_kind": "oss",
                    "template_id": first_oss_id,
                    "vote": "none",
                    "api_base_url": self.portal_local_url,
                },
            )
            assert v_none.get("ok") and (v_none.get("data") or {}).get("summary", {}).get("viewer_vote") is None, v_none
            feedback_vote_cycle_ok = True

        # Detect any newly simulated-published Official templates with `spotcheck-` prefix.
        sc_oss = self.dispatch("oss_catalog_search", {"query": "spotcheck-", "page": 1, "page_size": 50})["data"]
        sc_sk = self.dispatch("skill_catalog_search", {"query": "spotcheck-", "page": 1, "page_size": 50})["data"]
        sc_oss_ids = [it.get("slug") or it.get("name") for it in (sc_oss.get("items") or [])]
        sc_sk_ids = [it.get("id") or it.get("slug") for it in (sc_sk.get("items") or [])]

        summary = {
            "live": True,
            "ed25519_verified": True,
            "sync_source": oss.get("sync_source"),
            "catalog_version": oss.get("catalog_version"),
            "sequence": seq,
            "oss_total": oss_total,
            "skill_total": skill_total,
            "connectors_total": connectors_total,
            "solutions_total": solutions_total,
            "workflows_total": workflows_total,
            "feedback_summary_ok": feedback_summary_ok,
            "feedback_vote_cycle_ok": feedback_vote_cycle_ok,
            "spotcheck_oss_found": sc_oss_ids,
            "spotcheck_skills_found": sc_sk_ids,
        }
        self.record("official.catalog_v3_sync", "pass", summary)
        return summary

    def verify_starter_instantiation(
        self, template_id: str, project_name: str, folder_name: str
    ) -> Path:
        dest = self.work_dir / folder_name
        rep = self.dispatch(
            "template_instantiate_official",
            {
                "template_id": template_id,
                "dest_dir": str(dest),
                "project_name": project_name,
                "overwrite": False,
            },
            timeout=60.0,
        )["data"]
        assert rep.get("template_id") == template_id, rep
        for req_file in ("workspace.toml", "AGENTS.md", "wpmmcc.json", ".template-lock.json"):
            fpath = dest / req_file
            assert fpath.is_file(), f"Missing {req_file} in {template_id} output dir ({fpath})"
            assert fpath.stat().st_size > 0, f"Empty {req_file} in {template_id}"
        lock = json.loads((dest / ".template-lock.json").read_text(encoding="utf-8"))
        assert lock.get("template_id") == template_id, f"Unexpected lock for {template_id}: {lock}"
        return dest

    def _lookup_catalog_skill_item(self, skill_id: str) -> dict[str, Any] | None:
        raw_id = skill_id.strip()
        if not raw_id:
            return None
        candidates: list[str] = []
        for q in (
            raw_id,
            raw_id.replace("_", "-"),
            raw_id.split("_", 1)[-1].replace("_", "-") if "_" in raw_id else "",
        ):
            q_clean = q.strip()
            if q_clean and q_clean not in candidates:
                candidates.append(q_clean)
        for q in candidates:
            res = self.dispatch(
                "skill_catalog_search",
                {"query": q, "page": 1, "page_size": 50},
                timeout=30.0,
                expect_ok=False,
            )
            if res.get("ok") is not True:
                continue
            items = (res.get("data") or {}).get("items") or []
            for it in items:
                if it.get("id") == raw_id or it.get("slug") == raw_id:
                    return it
        return None

    def mount_extension_with_probe_fallback(
        self,
        skill_id: str,
        target_agents: list[str],
        scope: str,
        project_dir: Path | None = None,
        env_vars: dict[str, str] | None = None,
        inline_fallback: str | None = None,
    ) -> tuple[dict[str, Any], bool]:
        params: dict[str, Any] = {
            "skill_id": skill_id,
            "target_agents": target_agents,
            "scope": scope,
        }
        if project_dir is not None:
            params["project_dir_override"] = str(project_dir)
        if env_vars:
            params["env_vars"] = env_vars

        res = self.dispatch(
            "skill_verify_and_mount",
            params,
            project_dir=project_dir,
            timeout=60.0,
            expect_ok=False,
        )
        used_fallback = False
        if res.get("ok") is not True:
            err_code = (res.get("error") or {}).get("code", "")
            if err_code in (
                "ENV_UNAVAILABLE",
                "EnvUnavailable",
                "VALIDATION_FAILED",
                "ValidationFailed",
            ):
                # S2: Prefer the catalog item's own signed `skill_markdown` (preserving exact bytes
                # so pinned `content_sha256` verifies cleanly), falling back to synthetic inline only
                # when `skill_markdown` is empty.
                catalog_item = self._lookup_catalog_skill_item(skill_id)
                signed_md = (
                    catalog_item.get("skill_markdown")
                    if isinstance(catalog_item, dict)
                    and isinstance(catalog_item.get("skill_markdown"), str)
                    and catalog_item["skill_markdown"].strip()
                    else None
                )
                signed_manifest = (
                    catalog_item.get("plugin_manifest_json")
                    if signed_md is None
                    and isinstance(catalog_item, dict)
                    and isinstance(catalog_item.get("plugin_manifest_json"), str)
                    and catalog_item["plugin_manifest_json"].strip()
                    else None
                )
                override_payload = signed_md or signed_manifest or inline_fallback
                if override_payload:
                    params["inline_content_override"] = override_payload
                    res = self.dispatch(
                        "skill_verify_and_mount",
                        params,
                        project_dir=project_dir,
                        timeout=60.0,
                        expect_ok=True,
                    )
                    used_fallback = True
                else:
                    raise AssertionError(
                        f"skill_verify_and_mount({skill_id}) failed: {self.redactor.scrub_obj(res.get('error'))}"
                    )
            else:
                raise AssertionError(
                    f"skill_verify_and_mount({skill_id}) failed: {self.redactor.scrub_obj(res.get('error'))}"
                )
        data = res["data"]
        assert data.get("can_publish") is True, (
            f"Extension {skill_id} failed supply-chain gates: {data.get('gate_failures')}"
        )
        mounted_paths = data.get("mounted_paths") or []
        assert mounted_paths, f"No mounted_paths returned for {skill_id}"
        for mp in mounted_paths:
            assert Path(mp).is_file(), f"Mounted path missing on native OS disk: {mp}"
        return data, used_fallback

    def connect_channel_workspace(self) -> tuple[str, str, list[dict[str, Any]]] | None:
        if not self.channel_local_url or not self.channel_member:
            return None
        login_handle, password = extract_channel_creds(self.channel_member)
        conn_res = self.dispatch(
            "fade_workspace_connect_org",
            {
                "org_server_url": self.channel_local_url,
                "login_handle": login_handle,
                "password": password,
                "device_label": f"spotcheck-{self.round_name}-{self.platform_label}",
                "request_offline_lease": False,
            },
            timeout=30.0,
        )["data"]
        ws = conn_res.get("workspace") or {}
        ws_id = ws.get("workspace_id")
        assert isinstance(ws_id, str) and ws_id and ws_id != "personal", (
            f"Expected org workspace_id from FadeWorkspaceConnectOrg, got {ws}"
        )

        # Also obtain a member token directly from local channel proxy for raw API verification
        # (revisions / rollback visibility / mcp-gateway connections).
        st, _, login_raw = http_request_loopback(
            f"{self.channel_local_url}/v1/channel/auth/login",
            method="POST",
            json_body={"login_handle": login_handle, "password": password},
            timeout=20.0,
        )
        assert st == 200, f"[LIVE_CHANNEL] /v1/channel/auth/login returned HTTP {st}"
        member_tok = json.loads(login_raw.decode("utf-8")).get("access_token", "")
        assert member_tok, "[LIVE_CHANNEL] missing access_token on login"
        self.redactor.register_secret(member_tok)

        tpl_st, _, tpl_raw = http_request_loopback(
            f"{self.channel_local_url}/v1/channel/templates",
            headers={"Authorization": f"Bearer {member_tok}"},
            timeout=20.0,
        )
        assert tpl_st == 200, f"[LIVE_CHANNEL] GET /v1/channel/templates returned HTTP {tpl_st}"
        raw_templates = json.loads(tpl_raw.decode("utf-8")).get("templates") or []

        # Also query through real client command bus
        cat_res = self.dispatch(
            "fade_template_catalog_query",
            {"workspace_id": ws_id},
            timeout=25.0,
        )["data"]
        assert cat_res.get("org_catalog_unavailable") is not True, (
            f"Org catalog unavailable: {cat_res.get('org_catalog_error')}"
        )
        return ws_id, member_tok, raw_templates

    def _select_channel_template(
        self, templates: list[dict[str, Any]], wanted_kinds: tuple[str, ...]
    ) -> dict[str, Any] | None:
        approved = [
            t
            for t in templates
            if (t.get("approved_internal") is True or t.get("review_status") == "approved")
            and normalize_channel_resource_kind(str(t.get("resource_kind", ""))) in wanted_kinds
        ]
        if not approved:
            return None
        # Prefer spotcheck-prefixed templates when published for the spot-check run.
        for t in approved:
            ident = f"{t.get('template_id', '')} {t.get('name', '')}".lower()
            if "spotcheck" in ident:
                return t
        return approved[0]

    # ------------------------------------------------------------------
    # ROUND 1 (Batch A)
    # ------------------------------------------------------------------
    def run_round1(self) -> None:
        # 1. Live Official Catalog v3 sync + CLI parity
        sync_info = self.sync_live_official_catalog(require_thresholds=True)
        if sync_info.get("live"):
            cli_oss = self.run_cli(["oss", "search", "--query", "Dify", "--page", "1", "--page-size", "5"])
            assert (cli_oss.get("data") or {}).get("total", 0) >= 1, "CLI oss search Dify returned 0"
            cli_sk = self.run_cli(["skill", "search", "--query", "workflow", "--page", "1", "--page-size", "5"])
            assert (cli_sk.get("data") or {}).get("total", 0) >= 1, "CLI skill search workflow returned 0"
            self.record(
                "round1.cli_catalog_parity",
                "pass",
                {
                    "cli_oss_dify_hits": (cli_oss.get("data") or {}).get("total"),
                    "cli_skill_workflow_hits": (cli_sk.get("data") or {}).get("total"),
                },
            )

        # 2. Official Built-in Project Starters (45 starters + official-web-vite-api & official-ai-llm-rag)
        starters_data = self.dispatch("template_catalog_official")["data"]
        starters = starters_data.get("templates") or []
        assert len(starters) == 45, f"Expected 45 official built-in starters, got {len(starters)}"
        for st in starters:
            assert isinstance(st.get("requires_docker"), bool), f"Missing requires_docker on {st.get('template_id')}"
            assert isinstance(st.get("runtimes"), list), f"Missing runtimes on {st.get('template_id')}"
            assert isinstance(st.get("default_ports"), list), f"Missing default_ports on {st.get('template_id')}"

        web_dir = self.verify_starter_instantiation(
            "official-web-vite-api", "SpotCheck Web Vite API", "r1-web-vite-api"
        )
        rag_dir = self.verify_starter_instantiation(
            "official-ai-llm-rag", "SpotCheck AI LLM RAG", "r1-ai-llm-rag"
        )
        cli_projects = self.run_cli(["projects", "list"])
        proj_names = {p.get("name") for p in ((cli_projects.get("data") or {}).get("projects") or [])}
        assert "SpotCheck Web Vite API" in proj_names and "SpotCheck AI LLM RAG" in proj_names, proj_names
        self.record(
            "round1.official_builtin_starters",
            "pass",
            {
                "starters_count": len(starters),
                "instantiated": ["official-web-vite-api", "official-ai-llm-rag"],
                "native_sep": os.sep,
                "cli_indexed_verified": True,
            },
        )

        # 3. Official Cloud .tplpkg Template
        if self.portal_local_url:
            cl = self.dispatch(
                "cloud_templates_list",
                {"api_base_url": self.portal_local_url, "limit": 50},
                timeout=30.0,
            )["data"]
            cloud_items = cl.get("templates") or []
            target_tpl = None
            for item in cloud_items:
                item_id = item.get("id") or item.get("template_id") or ""
                hay = f"{item_id} {item.get('slug', '')} {item.get('name', '')}".lower()
                if "spotcheck-official-web-starter" in hay:
                    target_tpl = item
                    break
            if target_tpl is None:
                for item in cloud_items:
                    item_id = item.get("id") or item.get("template_id") or ""
                    hay = f"{item_id} {item.get('slug', '')} {item.get('name', '')}".lower()
                    if "spotcheck-" in hay:
                        target_tpl = item
                        break
            if target_tpl is None and cloud_items:
                target_tpl = cloud_items[0]

            if target_tpl is not None:
                tid = target_tpl.get("id") or target_tpl.get("template_id")
                assert isinstance(tid, str) and tid, f"CloudTemplateItem missing id/template_id: {target_tpl}"
                prev = self.dispatch(
                    "cloud_template_preview",
                    {"api_base_url": self.portal_local_url, "template_id": tid},
                    timeout=45.0,
                )["data"]
                assert prev.get("safe_to_import") is True, f"Cloud template {tid} not safe_to_import"
                wizard_fields = prev.get("wizard_fields") or []
                answers: dict[str, str] = {}
                for wf in wizard_fields:
                    key = wf.get("key") or wf.get("id")
                    if key:
                        default_val = wf.get("default") or wf.get("default_value") or "spotcheck-val"
                        answers[str(key)] = str(default_val)

                cloud_dest = self.work_dir / "r1-cloud-tplpkg"
                inst = self.dispatch(
                    "cloud_template_install",
                    {
                        "api_base_url": self.portal_local_url,
                        "template_id": tid,
                        "dest_dir": str(cloud_dest),
                        "project_name": "SpotCheck Cloud Starter",
                        "overwrite": False,
                        "wizard_answers": answers,
                    },
                    timeout=60.0,
                )["data"]
                assert (cloud_dest / "wpmmcc.json").is_file(), "Cloud install missing wpmmcc.json"
                assert (cloud_dest / ".template-lock.json").is_file(), "Cloud install missing .template-lock.json"
                lock_data = json.loads((cloud_dest / ".template-lock.json").read_text(encoding="utf-8"))
                self.record(
                    "round1.official_cloud_tplpkg",
                    "pass",
                    {
                        "template_id": tid,
                        "version": (
                            inst.get("template_version")
                            or lock_data.get("template_version")
                            or target_tpl.get("latest_version")
                            or target_tpl.get("version")
                        ),
                        "wizard_fields_count": len(wizard_fields),
                        "imported_files_count": inst.get("imported_files_count"),
                        "lock_verified": True,
                    },
                )
            else:
                self.record(
                    "round1.official_cloud_tplpkg",
                    "skip",
                    {"reason": "no_cloud_tplpkg_published_on_portal", "cloud_templates_total": 0},
                )
        else:
            self.record("round1.official_cloud_tplpkg", "skip", {"reason": "no_portal_origin"})

        # 4. Official OSS Templates across ai-agents, web-content, automation-ops
        if self.portal_local_url:
            dify_items = self.dispatch(
                "oss_catalog_search",
                {"query": "Dify", "category": "ai-agents", "delivery_form": "deployable_service", "page": 1, "page_size": 10},
            )["data"].get("items") or []
            ollama_items = self.dispatch(
                "oss_catalog_search",
                {"query": "Ollama", "category": "ai-agents", "delivery_form": "deployable_service", "page": 1, "page_size": 10},
            )["data"].get("items") or []
            svc_checked = []
            for label, arr in (("Dify", dify_items), ("Ollama", ollama_items)):
                hit = next((i for i in arr if label.lower() in (i.get("name", "") + " " + i.get("title", "")).lower()), arr[0] if arr else None)
                assert hit is not None, f"Missing deployable_service OSS item {label} in ai-agents"
                assert hit.get("delivery_form") == "deployable_service", hit
                assert int(hit.get("min_ram_gb") or 0) > 0, f"{label} min_ram_gb must be > 0"
                assert (hit.get("description_md") or "").strip(), f"{label} missing description_md"
                assert (hit.get("title") or "").strip(), f"{label} missing title"
                svc_checked.append({"name": hit.get("name"), "min_ram_gb": hit.get("min_ram_gb")})

            fw_hit = None
            for fw_q in ("Astro", "Next.js"):
                fw_res = self.dispatch(
                    "oss_catalog_search",
                    {"query": fw_q, "delivery_form": "dev_framework_starter", "page": 1, "page_size": 10},
                )["data"].get("items") or []
                if fw_res:
                    fw_hit = fw_res[0]
                    break
            assert fw_hit is not None, "Missing Astro / Next.js dev_framework_starter in OSS catalog"
            assert fw_hit.get("delivery_form") == "dev_framework_starter"

            trivy_res = self.dispatch(
                "oss_catalog_search",
                {"query": "Trivy", "delivery_form": "cli_desktop_tool", "page": 1, "page_size": 10},
            )["data"].get("items") or []
            trivy = next(
                (i for i in trivy_res if "trivy" in (i.get("name", "") + " " + i.get("slug", "")).lower()),
                None,
            )
            assert trivy is not None, "Missing Trivy cli_desktop_tool in OSS catalog"
            assert trivy.get("install_hint") == "brew install trivy", (
                f"Expected Trivy install_hint == 'brew install trivy', got {trivy.get('install_hint')!r}"
            )
            self.record(
                "round1.official_oss_delivery_forms",
                "pass",
                {
                    "deployable_services": svc_checked,
                    "dev_framework_starter": fw_hit.get("name"),
                    "cli_desktop_tool": trivy.get("name"),
                    "trivy_install_hint": trivy.get("install_hint"),
                },
            )
        else:
            self.record("round1.official_oss_delivery_forms", "skip", {"reason": "no_portal_origin"})

        # 5. Official Skills / Plugins / MCPs mount lifecycle across 5 Round-1 Agents (global & project)
        mounted_ext_keys: list[tuple[str, list[str], str, Path | None]] = []

        # 5a. skill_md in global scope across claude-code, cursor, codex
        wf_inline = (
            "---\nname: wpmmcc-workflow\ndescription: WPMMCC standard project workflow\n---\n"
            "# WPMMCC Standard Workflow\nFollow MCP/CLI contract v2.2.\n"
        )
        wf_mount, wf_fb = self.mount_extension_with_probe_fallback(
            "sk_wpmmcc_workflow",
            list(ROUND1_AGENTS_GLOBAL),
            scope="global",
            project_dir=None,
            inline_fallback=None if self.portal_local_url else wf_inline,
        )
        mounted_ext_keys.append(("sk_wpmmcc_workflow", list(ROUND1_AGENTS_GLOBAL), "global", None))

        # 5b. skill_md in project scope across vscode, github-copilot
        rel_inline = (
            "---\nname: wpmmcc-release\ndescription: WPMMCC release preflight gate\n---\n"
            "# WPMMCC Release Preflight\nVerify release artifacts and hygiene.\n"
        )
        rel_mount, _ = self.mount_extension_with_probe_fallback(
            "sk_wpmmcc_release",
            list(ROUND1_AGENTS_PROJECT),
            scope="project",
            project_dir=web_dir,
            inline_fallback=None if self.portal_local_url else rel_inline,
        )
        mounted_ext_keys.append(("sk_wpmmcc_release", list(ROUND1_AGENTS_PROJECT), "project", web_dir))

        # 5c. agent_plugin (`plg_claude_code_official` / `plg_fullstack_quality_pack`)
        plugin_id = "plg_claude_code_official"
        plugin_agents = ["claude-code"]
        if self.portal_local_url:
            if self._lookup_catalog_skill_item("plg_fullstack_quality_pack") is not None:
                plugin_id = "plg_fullstack_quality_pack"
                plugin_agents = ["claude-code", "cursor"]
        plg_inline = json.dumps(
            {
                "plugin_id": plugin_id,
                "slug": "claude-plugins-official",
                "name": "SpotCheck Plugin Pack",
                "version": "1.0.0",
                "description": "Representative agent plugin bundle",
                "skills": [{"slug": "spotcheck-review", "markdown": "# Review\nCheck PRs carefully.\n"}],
                "mcp_servers": {},
                "rules_markdown": "# Rules\nKeep changes minimal.\n",
                "slash_commands": [],
            }
        )
        plg_mount, _ = self.mount_extension_with_probe_fallback(
            plugin_id,
            plugin_agents,
            scope="project",
            project_dir=web_dir,
            inline_fallback=None if self.portal_local_url else plg_inline,
        )
        mounted_ext_keys.append((plugin_id, plugin_agents, "project", web_dir))

        # 5d. mcp_sse (`mcp_context7_sse`)
        ctx7_fallback = (
            "---\nname: mcp-context7-sse\ndescription: Context7 Live Docs SSE\n---\n"
            "# Context7 SSE\nEndpoint: https://mcp.context7.com/mcp\n"
        )
        ctx7_mount, ctx7_fb = self.mount_extension_with_probe_fallback(
            "mcp_context7_sse",
            ["claude-code", "cursor", "vscode"],
            scope="project",
            project_dir=rag_dir,
            inline_fallback=ctx7_fallback,
        )
        if self.portal_local_url:
            assert any(
                "https://mcp.context7.com/mcp" in Path(mp).read_text(encoding="utf-8", errors="replace")
                for mp in (ctx7_mount.get("mounted_paths") or [])
                if Path(mp).is_file()
            ), "Expected https://mcp.context7.com/mcp in mounted Context7 MCP config files"
        mounted_ext_keys.append(("mcp_context7_sse", ["claude-code", "cursor", "vscode"], "project", rag_dir))

        # 5e. Optional simulated-published Official Skill (`spotcheck-*`)
        spotcheck_skill_mounted = None
        for sc_id in sync_info.get("spotcheck_skills_found") or []:
            if isinstance(sc_id, str) and sc_id:
                self.mount_extension_with_probe_fallback(
                    sc_id,
                    ["claude-code"],
                    scope="project",
                    project_dir=web_dir,
                )
                mounted_ext_keys.append((sc_id, ["claude-code"], "project", web_dir))
                spotcheck_skill_mounted = sc_id
                break

        # Verify InstalledExtensionsList + real files on disk
        ext_list = self.dispatch("installed_extensions_list", {"workspace_id": "personal"})["data"]
        ext_items = ext_list.get("items") or []
        installed_ids = {it.get("skill_id") for it in ext_items}
        for ext_id, _, _, _ in mounted_ext_keys:
            assert ext_id in installed_ids, f"Expected {ext_id} in InstalledExtensionsList, got {installed_ids}"
        for it in ext_items:
            for mp in it.get("mounted_paths") or []:
                assert Path(mp).is_file(), f"Listed mounted path missing on disk: {mp}"

        # Cleanly uninstall all mounted extensions
        for ext_id, ags, sc, pdir in mounted_ext_keys:
            uninst_params: dict[str, Any] = {
                "extension_id_or_slug": ext_id,
                "target_agents": ags,
                "scope": sc,
            }
            if pdir is not None:
                uninst_params["project_dir_override"] = str(pdir)
            self.dispatch("skill_uninstall", uninst_params, project_dir=pdir)

        after_uninst = self.dispatch("installed_extensions_list", {"workspace_id": "personal"})["data"]
        remaining_ids = {it.get("skill_id") for it in (after_uninst.get("items") or [])}
        for ext_id, _, _, _ in mounted_ext_keys:
            assert ext_id not in remaining_ids, f"{ext_id} remained after SkillUninstall"

        self.record(
            "round1.official_extensions_lifecycle",
            "pass",
            {
                "agents_tested": list(ROUND1_AGENTS_GLOBAL) + list(ROUND1_AGENTS_PROJECT),
                "scopes_tested": ["global", "project"],
                "plugin_id": plugin_id,
                "mcp_context7_sse_mounted": True,
                "mcp_context7_probe_fallback": ctx7_fb,
                "wf_fallback": wf_fb,
                "spotcheck_official_skill_mounted": spotcheck_skill_mounted,
                "mounted_count": len(mounted_ext_keys),
                "uninstalled_cleanly": True,
            },
        )

        # 6. Live Channel Templates (Batch 1: project_template, skill, plugin)
        ch = self.connect_channel_workspace()
        if ch is None:
            self.record("round1.channel_batch1", "skip", {"reason": "no_channel_origin_or_creds"})
            return

        ch_ws_id, _member_tok, raw_templates = ch
        mat_results: dict[str, Any] = {"channel_templates_visible": len(raw_templates)}

        proj_tpl = self._select_channel_template(raw_templates, ("project_template",))
        if proj_tpl is not None:
            ch_proj_dir = self.work_dir / "r1-channel-project"
            res = self.dispatch(
                "org_template_materialize",
                {
                    "req": {
                        "workspace_id": ch_ws_id,
                        "template_id": proj_tpl["template_id"],
                        "mode": "create_project",
                        "target_project_dir": str(ch_proj_dir),
                        "project_name": "SpotCheck Channel Project",
                        "target_agents": [],
                    }
                },
                timeout=60.0,
            )["data"]
            assert (ch_proj_dir / "wpmmcc.json").is_file(), "Channel create_project missing wpmmcc.json"
            assert any(ch_proj_dir.iterdir()), "Channel create_project directory is empty"
            mat_results["project_template"] = {
                "template_id": proj_tpl["template_id"],
                "project_id": res.get("project_id"),
                "files_count": len(list(ch_proj_dir.rglob("*"))),
            }

        sk_tpl = self._select_channel_template(raw_templates, ("skill_md",))
        if sk_tpl is not None:
            res = self.dispatch(
                "org_template_materialize",
                {
                    "req": {
                        "workspace_id": ch_ws_id,
                        "template_id": sk_tpl["template_id"],
                        "mode": "mount_skill",
                        "target_project_dir": str(web_dir),
                        "target_agents": ["claude-code", "cursor"],
                    }
                },
                timeout=60.0,
            )["data"]
            mpaths = (
                res.get("mounted_paths")
                or (res.get("mount_result") or {}).get("mounted_paths")
                or []
            )
            assert mpaths, f"Channel mount_skill returned empty mounted_paths: {res}"
            for mp in mpaths:
                assert Path(mp).is_file(), f"Channel skill file missing on disk: {mp}"
            mat_results["skill"] = {
                "template_id": sk_tpl["template_id"],
                "mounted_paths_count": len(mpaths),
            }

        plg_tpl = self._select_channel_template(raw_templates, ("agent_plugin",))
        if plg_tpl is not None:
            res = self.dispatch(
                "org_template_materialize",
                {
                    "req": {
                        "workspace_id": ch_ws_id,
                        "template_id": plg_tpl["template_id"],
                        "mode": "mount_extension",
                        "target_project_dir": str(web_dir),
                        "target_agents": ["claude-code"],
                    }
                },
                timeout=60.0,
            )["data"]
            mpaths = (
                res.get("mounted_paths")
                or (res.get("mount_result") or {}).get("mounted_paths")
                or []
            )
            assert mpaths, f"Channel plugin materialize returned empty mounted_paths: {res}"
            for mp in mpaths:
                assert Path(mp).is_file(), f"Channel plugin file missing on disk: {mp}"
            mat_results["plugin"] = {
                "template_id": plg_tpl["template_id"],
                "mounted_paths_count": len(mpaths),
            }

        self.dispatch("fade_workspace_switch", {"workspace_id": "personal"})
        self.record("round1.channel_batch1", "pass", mat_results)

    # ------------------------------------------------------------------
    # ROUND 2 (Batch B)
    # ------------------------------------------------------------------
    def run_round2(self) -> None:
        # 1. Live Official Catalog v3 sync confirming monotonic sequence & v2 updates
        sync_info = self.sync_live_official_catalog(require_thresholds=True)
        if self.portal_local_url:
            second_sync = self.dispatch(
                "oss_catalog_search",
                {"api_base_url": self.portal_local_url, "force_sync": True, "page": 1, "page_size": 5},
                timeout=45.0,
            )["data"]
            seq2 = int(second_sync.get("sequence") or 0)
            assert seq2 >= int(sync_info.get("sequence") or 0), (
                f"Catalog sequence regressed: {seq2} < {sync_info.get('sequence')}"
            )
            self.record(
                "round2.catalog_monotonic_sequence",
                "pass",
                {"seq_first": sync_info.get("sequence"), "seq_second": seq2},
            )

        # 2. Official Built-in Starters (monorepo, script, hardware) + Cloud .tplpkg v1 -> v2 upgrade check
        starters = self.dispatch("template_catalog_official")["data"].get("templates") or []
        assert len(starters) == 45, f"Expected 45 starters, got {len(starters)}"

        def pick_starter(preferred: tuple[str, ...], profile_name: str) -> str:
            ids = [s.get("template_id", "") for s in starters]
            for pref in preferred:
                if pref in ids:
                    return pref
            for s in starters:
                if str(s.get("profile", "")).lower() == profile_name:
                    return str(s["template_id"])
            raise AssertionError(f"No built-in starter found for profile {profile_name}")

        monorepo_id = pick_starter(
            ("official-monorepo-pnpm", "official-monorepo-fullstack", "official-monorepo-cms-store"),
            "monorepo",
        )
        script_id = pick_starter(
            ("official-script-n8n-workflows", "official-script-python-uv"),
            "script",
        )
        hw_id = pick_starter(
            ("official-hardware-pio", "official-hardware-iot-telemetry"),
            "hardware",
        )

        mono_dir = self.verify_starter_instantiation(monorepo_id, "SpotCheck Monorepo", "r2-monorepo")
        script_dir = self.verify_starter_instantiation(script_id, "SpotCheck Script", "r2-script")
        hw_dir = self.verify_starter_instantiation(hw_id, "SpotCheck Hardware", "r2-hardware")
        self.record(
            "round2.official_builtin_starters",
            "pass",
            {"instantiated": [monorepo_id, script_id, hw_id]},
        )

        # Cloud .tplpkg v2 version check + genuine TemplatePack -> TemplateImport -> TemplateUpgrade v1->v2
        upgrade_detail: dict[str, Any] = {}
        if self.portal_local_url:
            cl = self.dispatch(
                "cloud_templates_list",
                {"api_base_url": self.portal_local_url, "limit": 50},
                timeout=30.0,
            )["data"]
            cloud_items = cl.get("templates") or []
            spot_cloud = next(
                (
                    it
                    for it in cloud_items
                    if "spotcheck-"
                    in f"{it.get('id') or it.get('template_id') or ''} {it.get('slug', '')}".lower()
                ),
                cloud_items[0] if cloud_items else None,
            )
            if spot_cloud is not None:
                tid = spot_cloud.get("id") or spot_cloud.get("template_id")
                assert isinstance(tid, str) and tid, f"CloudTemplateItem missing id/template_id: {spot_cloud}"
                prev = self.dispatch(
                    "cloud_template_preview",
                    {"api_base_url": self.portal_local_url, "template_id": tid},
                    timeout=45.0,
                )["data"]
                cloud_ver = (
                    (prev.get("manifest") or {}).get("version")
                    or spot_cloud.get("latest_version")
                    or spot_cloud.get("version")
                    or ""
                )
                upgrade_detail["live_cloud_template_id"] = tid
                upgrade_detail["live_cloud_version"] = cloud_ver
                upgrade_detail["live_cloud_is_v2_or_higher"] = parse_semver_tuple(cloud_ver) >= (2, 0, 0)

        # Real TemplateUpgrade living-upgrade test (v1.0.0 -> v2.0.0) on native OS disk
        src_proj = self.work_dir / "r2-tpl-src"
        self.run_cli(["init", "--dir", str(src_proj), "--name", "Upgrade Source", "--project-type", "web"])
        (src_proj / "AGENTS.md").write_text("# Agents v1\nManaged rule v1.\n", encoding="utf-8")
        (src_proj / "workspace.toml").write_text(
            'schema_version = "1.0"\nprofile = "web"\n\n[[services]]\nid = "app"\nlabel = "App"\nprovider = "mise"\n',
            encoding="utf-8",
        )
        pkg_v1 = self.work_dir / "spotcheck-upg-v1.tplpkg"
        self.dispatch(
            "template_pack",
            {
                "output_path": str(pkg_v1),
                "template_id": "spotcheck-living-upgrade",
                "name": "SpotCheck Living Upgrade",
                "version": "1.0.0",
                "description": "v1 template package",
                "clean_skeleton": True,
            },
            project_dir=src_proj,
        )
        upg_proj = self.work_dir / "r2-tpl-upgraded"
        self.dispatch(
            "template_import",
            {
                "template_path": str(pkg_v1),
                "dest_dir": str(upg_proj),
                "project_name": "SpotCheck Upgraded App",
                "overwrite": False,
                "allow_unsigned": True,
            },
        )
        (upg_proj / "user_business.txt").write_text("user custom code preserved\n", encoding="utf-8")

        # Update managed AGENTS.md and pack v2.0.0
        (src_proj / "AGENTS.md").write_text("# Agents v2\nManaged rule v2 upgraded.\n", encoding="utf-8")
        pkg_v2 = self.work_dir / "spotcheck-upg-v2.tplpkg"
        self.dispatch(
            "template_pack",
            {
                "output_path": str(pkg_v2),
                "template_id": "spotcheck-living-upgrade",
                "name": "SpotCheck Living Upgrade",
                "version": "2.0.0",
                "description": "v2 template package",
                "clean_skeleton": True,
            },
            project_dir=src_proj,
        )
        upg_rep = self.dispatch(
            "template_upgrade",
            {"template_path": str(pkg_v2)},
            project_dir=upg_proj,
        )["data"]
        assert upg_rep.get("from_version") == "1.0.0", upg_rep
        assert upg_rep.get("to_version") == "2.0.0", upg_rep
        assert "Managed rule v2 upgraded." in (upg_proj / "AGENTS.md").read_text(encoding="utf-8")
        assert (upg_proj / "user_business.txt").read_text(encoding="utf-8").strip() == "user custom code preserved"
        upgrade_detail.update(
            {
                "from_version": upg_rep.get("from_version"),
                "to_version": upg_rep.get("to_version"),
                "fully_applied": upg_rep.get("fully_applied"),
                "user_file_preserved": True,
            }
        )
        self.record("round2.template_v1_to_v2_upgrade", "pass", upgrade_detail)

        # 3. Official OSS Templates across app-backend, data-bi (postgres), collab-office (outline), hardware-iot (mosquitto)
        if self.portal_local_url:
            app_be = self.dispatch(
                "oss_catalog_search",
                {"category": "app-backend", "page": 1, "page_size": 10},
            )["data"]
            assert int(app_be.get("total") or 0) > 0, "Expected app-backend OSS items > 0"

            pg_items = self.dispatch(
                "oss_catalog_search",
                {"query": "postgres", "category": "data-bi", "page": 1, "page_size": 50},
            )["data"].get("items") or []
            pg = next(
                (
                    i
                    for i in pg_items
                    if i.get("id") == 403
                    or (i.get("slug") or "").lower() in ("postgres-postgres", "postgres", "postgresql")
                    or (i.get("name") or "").lower() in ("postgres", "postgresql")
                ),
                None,
            )
            assert pg is not None, f"Missing postgres (id=403 / slug=postgres-postgres) in data-bi OSS catalog"
            assert (pg.get("health_path") or "") == "", (
                f"Expected postgres health_path == '', got {pg.get('health_path')!r}"
            )

            outline_items = self.dispatch(
                "oss_catalog_search",
                {"query": "outline", "category": "collab-office", "page": 1, "page_size": 24},
            )["data"].get("items") or []
            if not outline_items:
                outline_items = self.dispatch(
                    "oss_catalog_search", {"query": "outline", "page": 1, "page_size": 24}
                )["data"].get("items") or []
            outline = next(
                (i for i in outline_items if "outline" in (i.get("name", "") + " " + i.get("slug", "")).lower()),
                None,
            )
            assert outline is not None, "Missing outline in OSS catalog"
            assert isinstance(outline.get("env_specs"), list) and len(outline.get("env_specs")) > 0, (
                f"Expected non-empty env_specs on outline, got {outline.get('env_specs')!r}"
            )

            mosq_items = self.dispatch(
                "oss_catalog_search",
                {"query": "mosquitto", "page": 1, "page_size": 24},
            )["data"].get("items") or []
            mosq = next(
                (i for i in mosq_items if "mosquitto" in (i.get("name", "") + " " + i.get("slug", "")).lower()),
                None,
            )
            assert mosq is not None, "Missing mosquitto in OSS catalog"
            assert (mosq.get("health_path") or "") == "", (
                f"Expected mosquitto health_path == '', got {mosq.get('health_path')!r}"
            )

            self.record(
                "round2.official_oss_categories",
                "pass",
                {
                    "app_backend_total": app_be.get("total"),
                    "postgres_health_path": pg.get("health_path"),
                    "outline_env_specs_count": len(outline.get("env_specs") or []),
                    "mosquitto_health_path": mosq.get("health_path"),
                },
            )
        else:
            self.record("round2.official_oss_categories", "skip", {"reason": "no_portal_origin"})

        # 4. Official Extensions (Round 2 Batch across 8 agents + POSTGRES_URL + Cloudflare + DeepWiki + Upgrade/Rollback/Uninstall)
        r2_mounted: list[tuple[str, list[str], str, Path | None]] = []

        # 4a. collab-office skill_md
        collab_skill_id = "sk_wpmmcc_spec_elicit"
        if self.portal_local_url:
            co_items = self.dispatch(
                "skill_catalog_search",
                {"category_id": "collab-office", "kind": "skill_md", "page": 1, "page_size": 50},
            )["data"].get("items") or []
            co_inline = next((i for i in co_items if (i.get("skill_markdown") or "").strip()), None)
            if co_inline is not None:
                collab_skill_id = co_inline["id"]
            elif co_items:
                collab_skill_id = co_items[0]["id"]
        collab_fallback = (
            "---\nname: collab-office-spotcheck\ndescription: Collab office skill\n---\n"
            "# Collab Office Spotcheck\nStructured team office collaboration guidance.\n"
        )
        self.mount_extension_with_probe_fallback(
            collab_skill_id,
            list(ROUND2_AGENTS_GROUP_A),
            scope="project",
            project_dir=mono_dir,
            inline_fallback=collab_fallback,
        )
        r2_mounted.append((collab_skill_id, list(ROUND2_AGENTS_GROUP_A), "project", mono_dir))

        # 4b. mcp_official_postgres with POSTGRES_URL injection
        pg_url = "postgresql://spotuser:spotpass2026@127.0.0.1:5432/spotcheck_db"
        self.redactor.register_secret("spotpass2026")
        pg_mount, pg_fb = self.mount_extension_with_probe_fallback(
            "mcp_official_postgres",
            list(ROUND2_AGENTS_GROUP_B),
            scope="project",
            project_dir=mono_dir,
            env_vars={"POSTGRES_URL": pg_url},
            inline_fallback=None if shutil.which("npx") else "---\nname: postgres-mcp\ndescription: Postgres MCP\n---\n# Postgres\n",
        )
        r2_mounted.append(("mcp_official_postgres", list(ROUND2_AGENTS_GROUP_B), "project", mono_dir))
        if not pg_fb:
            # Verify POSTGRES_URL injected and placeholder postgresql://localhost/mydb is ABSENT
            injected_found = False
            for mp in pg_mount.get("mounted_paths") or []:
                txt = Path(mp).read_text(encoding="utf-8", errors="replace")
                assert "postgresql://localhost/mydb" not in txt, (
                    f"Placeholder postgresql://localhost/mydb leaked into {mp}"
                )
                if "spotcheck_db" in txt:
                    injected_found = True
            assert injected_found, "Expected injected POSTGRES_URL in mounted postgres MCP config files"

        # 4c. mcp_cloudflare_docs_remote (`mcp_http` -> https://docs.mcp.cloudflare.com/mcp; global scope for windsurf global_only)
        cf_skill_id = "mcp_cloudflare_docs_remote"
        cf_expected_url = "https://docs.mcp.cloudflare.com/mcp"
        if self.portal_local_url:
            cf_item = self._lookup_catalog_skill_item(cf_skill_id)
            if cf_item is None:
                cf_skill_id = "mcp_cloudflare_remote"
                cf_expected_url = "https://mcp.cloudflare.com/mcp"
                cf_item = self._lookup_catalog_skill_item(cf_skill_id)
            if cf_item is not None:
                assert (
                    cf_expected_url in (cf_item.get("install_cmd") or "")
                    or cf_expected_url in (cf_item.get("url") or "")
                ), f"Unexpected Cloudflare MCP endpoint: {cf_item.get('install_cmd')!r}"
        cf_mount, cf_fb = self.mount_extension_with_probe_fallback(
            cf_skill_id,
            ["gemini-cli", "windsurf"],
            scope="global",
            project_dir=None,
            inline_fallback=f"---\nname: cloudflare-docs-remote-mcp\ndescription: Cloudflare Docs Remote MCP\n---\n# Cloudflare\n{cf_expected_url}\n",
        )
        if self.portal_local_url:
            assert any(
                cf_expected_url in Path(mp).read_text(encoding="utf-8", errors="replace")
                for mp in (cf_mount.get("mounted_paths") or [])
                if Path(mp).is_file()
            ), f"Expected {cf_expected_url} in mounted Cloudflare MCP config files"
        r2_mounted.append((cf_skill_id, ["gemini-cli", "windsurf"], "global", None))

        # 4d. mcp_deepwiki_sse (`mcp_sse`; global scope)
        dw_mount, dw_fb = self.mount_extension_with_probe_fallback(
            "mcp_deepwiki_sse",
            ["cline", "antigravity"],
            scope="global",
            project_dir=None,
            inline_fallback="---\nname: mcp-deepwiki-sse\ndescription: DeepWiki SSE\n---\n# DeepWiki\nhttps://mcp.deepwiki.com/mcp\n",
        )
        if self.portal_local_url:
            assert any(
                "https://mcp.deepwiki.com/mcp" in Path(mp).read_text(encoding="utf-8", errors="replace")
                for mp in (dw_mount.get("mounted_paths") or [])
                if Path(mp).is_file()
            ), "Expected https://mcp.deepwiki.com/mcp in mounted DeepWiki MCP config files"
        r2_mounted.append(("mcp_deepwiki_sse", ["cline", "antigravity"], "global", None))

        # 4e. SkillUpgrade -> InstalledExtensionsList (`has_backup: true`) -> SkillRollback -> SkillUninstall
        rb_slug = "spotcheck-rb-skill"
        rb_v1 = "---\nname: spotcheck-rb-skill\ndescription: Rollback probe v1\n---\n# Version 1 Marker\n"
        rb_v2 = "---\nname: spotcheck-rb-skill\ndescription: Rollback probe v2\n---\n# Version 2 Marker\n"
        inst_rb = self.dispatch(
            "skill_verify_and_mount",
            {
                "skill_id": rb_slug,
                "target_agents": ["gemini-cli", "antigravity"],
                "inline_content_override": rb_v1,
                "project_dir_override": str(hw_dir),
                "scope": "project",
            },
            project_dir=hw_dir,
        )["data"]
        upg_rb = self.dispatch(
            "skill_upgrade",
            {
                "skill_id": rb_slug,
                "target_agents": ["gemini-cli", "antigravity"],
                "inline_content_override": rb_v2,
                "project_dir_override": str(hw_dir),
                "scope": "project",
            },
            project_dir=hw_dir,
        )["data"]
        assert upg_rb.get("upgraded") is True, upg_rb
        ext_list_r2 = self.dispatch(
            "installed_extensions_list", {"workspace_id": "personal"}, project_dir=hw_dir
        )["data"]
        rb_rec = next((i for i in (ext_list_r2.get("items") or []) if i.get("slug") == rb_slug), None)
        assert rb_rec is not None and rb_rec.get("has_backup") is True, (
            f"Expected has_backup=true for {rb_slug}: {rb_rec}"
        )
        rb_res = self.dispatch(
            "skill_rollback",
            {
                "req": {
                    "skill_id": rb_slug,
                    "scope": "project",
                    "target_agents": ["gemini-cli", "antigravity"],
                    "project_dir_override": str(hw_dir),
                }
            },
            project_dir=hw_dir,
        )["data"]
        assert rb_res.get("rolled_back") is True, rb_res
        assert any(
            "Version 1 Marker" in Path(mp).read_text(encoding="utf-8", errors="replace")
            for mp in (inst_rb.get("mounted_paths") or [])
            if Path(mp).is_file()
        ), "SkillRollback did not restore v1 content on disk"

        # Uninstall all Round 2 mounted extensions cleanly
        r2_mounted.append((rb_slug, ["gemini-cli", "antigravity"], "project", hw_dir))
        for ext_id, ags, ext_scope, pdir in r2_mounted:
            uninst_params: dict[str, Any] = {
                "extension_id_or_slug": ext_id,
                "target_agents": ags,
                "scope": ext_scope,
            }
            if pdir is not None:
                uninst_params["project_dir_override"] = str(pdir)
            self.dispatch(
                "skill_uninstall",
                uninst_params,
                project_dir=pdir,
            )

        self.record(
            "round2.official_extensions_lifecycle",
            "pass",
            {
                "agents_tested": list(ROUND2_AGENTS_GROUP_A) + list(ROUND2_AGENTS_GROUP_B),
                "collab_skill_id": collab_skill_id,
                "postgres_url_injected_no_placeholder": not pg_fb,
                "cloudflare_remote_fallback": cf_fb,
                "deepwiki_sse_fallback": dw_fb,
                "upgrade_rollback_uninstall_ok": True,
            },
        )

        # 5. 39 Platform Connectors: multi-key Feishu, query-key Amap, OAuth2 PKCE S256, Grants lifecycle
        mock_srv = LocalMockConnectorServer()
        mock_url = mock_srv.start()
        try:
            platforms = self.dispatch("mcp_platforms_catalog_list", {})["data"]
            assert int(platforms.get("total") or 0) >= 39, platforms

            self.redactor.register_secret("sec_spot_2")
            self.redactor.register_secret("amap_spot_key_99")

            fs_conn = self.dispatch(
                "data_connection_connect",
                {
                    "req": {
                        "workspace_id": "personal",
                        "platform_id": "feishu",
                        "app_name": "SpotCheck Feishu",
                        "transport_kind": "official_remote_http",
                        "auth_mode": "bearer_token",
                        "endpoint_url": f"{mock_url}/feishu",
                        "token_or_secret": json.dumps(
                            {"FEISHU_APP_ID": "cli_spot_1", "FEISHU_APP_SECRET": "sec_spot_2"}
                        ),
                        "granted_scopes": "read_only",
                    }
                },
            )["data"]
            feishu_app_id = fs_conn["application"]["app_id"]
            fs_test = self.dispatch(
                "data_connection_test",
                {"workspace_id": "personal", "connection_id": feishu_app_id},
            )["data"]
            assert fs_test.get("ok") is True, fs_test

            amap_conn = self.dispatch(
                "data_connection_connect",
                {
                    "req": {
                        "workspace_id": "personal",
                        "platform_id": "amap",
                        "app_name": "SpotCheck Amap",
                        "transport_kind": "official_remote_http",
                        "auth_mode": "api_key",
                        "endpoint_url": f"{mock_url}/amap",
                        "token_or_secret": json.dumps({"AMAP_MAPS_API_KEY": "amap_spot_key_99"}),
                        "granted_scopes": "read_only",
                    }
                },
            )["data"]
            amap_app_id = amap_conn["application"]["app_id"]
            amap_test = self.dispatch(
                "data_connection_test",
                {"workspace_id": "personal", "connection_id": amap_app_id},
            )["data"]
            assert amap_test.get("ok") is True, amap_test

            # Verify multi-key Feishu headers & query-key Amap were actually transmitted
            assert any(
                c["path"] == "/feishu"
                and c["headers"].get("x-feishu-app-id") == "cli_spot_1"
                and c["headers"].get("x-feishu-app-secret") == "sec_spot_2"
                for c in mock_srv.captured
            ), "Feishu multi-key headers not observed on mock endpoint"
            assert any(
                c["path"] == "/amap" and "key=amap_spot_key_99" in c["query"]
                for c in mock_srv.captured
            ), "Amap query-key parameter not observed on mock endpoint"

            # OAuth2 PKCE start with custom oauth_client_id & oauth_authorize_url
            pkce_res = self.dispatch(
                "data_connection_connect",
                {
                    "req": {
                        "workspace_id": "personal",
                        "platform_id": "github",
                        "app_name": "SpotCheck GitHub OAuth",
                        "transport_kind": "official_remote_http",
                        "auth_mode": "oauth2_pkce",
                        "oauth_client_id": "spotcheck_github_client_01",
                        "oauth_authorize_url": "https://github.com/login/oauth/authorize",
                        "granted_scopes": "read_only",
                    }
                },
            )["data"]
            assert pkce_res.get("status") == "awaiting_oauth_callback", pkce_res
            pkce_start = pkce_res.get("pkce_start") or {}
            assert pkce_start.get("code_challenge_method") == "S256", pkce_start
            assert pkce_start.get("redirect_uri") == "wpmmcc://oauth/callback", pkce_start
            assert "code_challenge_method=S256" in (pkce_start.get("authorize_url") or ""), pkce_start

            # DataConnectionGrant -> DataConnectionGrantsList -> DataConnectionGrantRevoke
            g_res = self.dispatch(
                "data_connection_grant",
                {
                    "req": {
                        "workspace_id": "personal",
                        "app_id": feishu_app_id,
                        "subject_type": "agent",
                        "subject_id": "claude-code",
                        "access_mode": "read_only",
                        "allowed_tools": ["read_docs"],
                    }
                },
            )["data"]
            grant_id = g_res["grant"]["grant_id"]
            grants_list = self.dispatch(
                "data_connection_grants_list",
                {"workspace_id": "personal", "app_id": feishu_app_id},
            )["data"].get("grants") or []
            assert any(g.get("grant_id") == grant_id for g in grants_list), grants_list

            rev = self.dispatch(
                "data_connection_grant_revoke",
                {"workspace_id": "personal", "grant_id": grant_id},
            )["data"]
            assert rev.get("revoked_grant_id") == grant_id, rev
            grants_after = self.dispatch(
                "data_connection_grants_list",
                {"workspace_id": "personal", "app_id": feishu_app_id},
            )["data"].get("grants") or []
            assert not any(g.get("grant_id") == grant_id for g in grants_after), grants_after

            self.record(
                "round2.connectors_pkce_and_grants",
                "pass",
                {
                    "platforms_total": platforms.get("total"),
                    "feishu_multikey_ok": True,
                    "amap_query_key_ok": True,
                    "oauth_pkce_s256_ok": True,
                    "grant_list_revoke_ok": True,
                },
            )
        finally:
            mock_srv.stop()

        # 6. 4 Canonical Workflow Templates + 2 Industry Solutions
        wf_list = self.dispatch("workflow_templates_list", {})["data"].get("items") or []
        wf_by_id = {w.get("template_id"): w for w in wf_list}
        instantiated_wfs: list[dict[str, Any]] = []
        for wft_id in CANONICAL_WORKFLOWS_ROUND2:
            assert wft_id in wf_by_id, f"Missing canonical workflow template {wft_id}"
            req_bindings = wf_by_id[wft_id].get("required_bindings") or []
            assert len(req_bindings) > 0, f"{wft_id} missing required_bindings"
            inst = self.dispatch(
                "workflow_template_instantiate",
                {
                    "workspace_id": "personal",
                    "template_id": wft_id,
                    "project_dir": str(mono_dir),
                },
            )["data"]
            wf_id = inst["workflow_id"]
            insp = self.dispatch(
                "workflow_inspect",
                {"workflow_id": wf_id, "workspace_id": "personal"},
            )["data"]
            assert int(insp.get("node_count") or 0) >= 2, insp
            assert len(str(insp.get("definition_sha256") or "")) == 64, insp
            # Re-save through workflow_save to enforce full DAG + URL validation via workflow-engine
            wf_def = insp["workflow"]
            assert wf_def.get("schema_version") == 1, wf_def
            self.dispatch("workflow_save", {"definition": wf_def})
            instantiated_wfs.append(
                {
                    "template_id": wft_id,
                    "workflow_id": wf_id,
                    "node_count": insp.get("node_count"),
                    "required_bindings_count": len(req_bindings),
                }
            )

        sols = self.dispatch("catalog_industry_solutions_list", {})["data"].get("items") or []
        sol_by_id = {s.get("solution_id"): s for s in sols}
        sol_checked: list[dict[str, Any]] = []
        for sol_id in ("sol_ecommerce_retail", "sol_manufacturing_mes"):
            assert sol_id in sol_by_id, f"Missing industry solution {sol_id}"
            sol = sol_by_id[sol_id]
            sample_raw = sol.get("sample_workflow_json")
            assert isinstance(sample_raw, str) and sample_raw.strip(), (
                f"{sol_id} missing sample_workflow_json"
            )
            sample_wf = json.loads(sample_raw)
            assert sample_wf.get("schema_version") == 1, f"{sol_id} invalid schema_version"
            assert len(sample_wf.get("nodes") or []) >= 2, f"{sol_id} sample workflow has <2 nodes"
            # Validate sample workflow through real WorkflowSave DAG validator
            sample_wf["workflow_id"] = f"wf_spot_{sol_id}"
            sample_wf["workspace_id"] = "personal"
            self.dispatch("workflow_save", {"definition": sample_wf})
            if sol_id == "sol_manufacturing_mes":
                oss_ids = [str(x) for x in (sol.get("oss_project_ids") or [])]
                assert "302" not in oss_ids, (
                    f"sol_manufacturing_mes must NOT contain duplicate Odoo #302: {oss_ids}"
                )
            sol_checked.append(
                {
                    "solution_id": sol_id,
                    "nodes": len(sample_wf.get("nodes") or []),
                    "oss_count": len(sol.get("oss_project_ids") or []),
                }
            )

        self.record(
            "round2.workflows_and_solutions",
            "pass",
            {"workflows": instantiated_wfs, "solutions": sol_checked},
        )

        # 7. Live Channel Templates (Batch 2: mcp, workflow_template, revisions/rollback visibility, mcp-gateway list)
        ch = self.connect_channel_workspace()
        if ch is None:
            self.record("round2.channel_batch2", "skip", {"reason": "no_channel_origin_or_creds"})
            return

        ch_ws_id, member_tok, raw_templates = ch
        ch_b2: dict[str, Any] = {"channel_templates_visible": len(raw_templates)}

        mcp_tpl = self._select_channel_template(
            raw_templates, ("mcp", "mcp_stdio", "mcp_http", "mcp_sse")
        )
        if mcp_tpl is not None:
            res = self.dispatch(
                "org_template_materialize",
                {
                    "req": {
                        "workspace_id": ch_ws_id,
                        "template_id": mcp_tpl["template_id"],
                        "mode": "mount_skill",
                        "target_project_dir": str(mono_dir),
                        "target_agents": ["claude-code", "cursor"],
                    }
                },
                timeout=60.0,
            )["data"]
            mpaths = (
                res.get("mounted_paths")
                or (res.get("mount_result") or {}).get("mounted_paths")
                or []
            )
            assert mpaths, f"Channel MCP materialize returned empty mounted_paths: {res}"
            for mp in mpaths:
                assert Path(mp).is_file(), f"Channel MCP config missing on disk: {mp}"
            ch_b2["mcp"] = {
                "template_id": mcp_tpl["template_id"],
                "resource_kind": res.get("resource_kind"),
                "mounted_paths_count": len(mpaths),
            }

        wf_tpl = self._select_channel_template(raw_templates, ("workflow_template",))
        if wf_tpl is not None:
            res = self.dispatch(
                "org_template_materialize",
                {
                    "req": {
                        "workspace_id": ch_ws_id,
                        "template_id": wf_tpl["template_id"],
                        "mode": "import_workflow",
                        "target_project_dir": str(mono_dir),
                        "target_agents": [],
                    }
                },
                timeout=60.0,
            )["data"]
            ch_wf_id = res["workflow_id"]
            wf_path = Path(res["workflow_path"])
            assert wf_path.is_file(), f"Channel workflow file missing on disk: {wf_path}"
            insp = self.dispatch(
                "workflow_inspect", {"workflow_id": ch_wf_id, "workspace_id": ch_ws_id}
            )["data"]
            assert int(insp.get("node_count") or 0) >= 1, insp
            ch_b2["workflow_template"] = {
                "template_id": wf_tpl["template_id"],
                "workflow_id": ch_wf_id,
                "node_count": insp.get("node_count"),
            }

        # Check revision v1 -> v2 & rollback visibility across Channel templates
        multi_rev_templates = []
        for t in raw_templates:
            revs = t.get("revisions") if isinstance(t.get("revisions"), list) else []
            if len(revs) >= 2:
                multi_rev_templates.append(
                    {
                        "template_id": t.get("template_id"),
                        "latest_version": t.get("latest_version"),
                        "published_version": t.get("published_version"),
                        "revisions_count": len(revs),
                    }
                )
        ch_b2["multi_revision_templates_visible"] = multi_rev_templates

        # Verify Channel MCP Gateway list endpoint
        gw_st, _, gw_raw = http_request_loopback(
            f"{self.channel_local_url}/v1/channel/mcp-gateway/connections",
            headers={"Authorization": f"Bearer {member_tok}"},
            timeout=20.0,
        )
        assert gw_st == 200, f"[LIVE_CHANNEL] GET /v1/channel/mcp-gateway/connections HTTP {gw_st}"
        gw_json = json.loads(gw_raw.decode("utf-8"))
        assert isinstance(gw_json.get("connections"), list), gw_json
        ch_b2["mcp_gateway_connections_count"] = len(gw_json["connections"])

        self.dispatch("fade_workspace_switch", {"workspace_id": "personal"})
        self.record("round2.channel_batch2", "pass", ch_b2)

    # ------------------------------------------------------------------
    # ROUND 3 (Batch C)
    # ------------------------------------------------------------------
    def run_round3(self) -> None:
        # 1. Sync Official Catalog v3
        self.sync_live_official_catalog(require_thresholds=True)

        # 2. Deep UI-Bridge Pagination Walk (pages 1, 2, 10, last)
        if self.portal_local_url:
            page_size = 24

            def walk_pages(
                cmd: str, base_params: dict[str, Any], min_total: int, id_field: str
            ) -> dict[str, Any]:
                p1 = self.dispatch(cmd, {**base_params, "page": 1, "page_size": page_size})["data"]
                total = int(p1.get("total") or 0)
                assert total >= min_total, f"{cmd}({base_params}) expected total >= {min_total}, got {total}"
                last_page = max(1, math.ceil(total / page_size))
                pages_to_walk = sorted({1, 2, min(10, last_page), last_page})
                seen_ids: set[str] = set()
                counts: dict[int, int] = {}
                for pg in pages_to_walk:
                    res = (
                        p1
                        if pg == 1
                        else self.dispatch(cmd, {**base_params, "page": pg, "page_size": page_size})["data"]
                    )
                    assert int(res.get("total") or 0) == total, (
                        f"Inconsistent total across pages for {cmd}: {res.get('total')} != {total}"
                    )
                    items = res.get("items") or []
                    assert len(items) > 0, f"Empty page {pg}/{last_page} for {cmd}({base_params})"
                    if pg == last_page:
                        expected_last = total - (last_page - 1) * page_size
                        assert len(items) == expected_last, (
                            f"Last page {pg} count {len(items)} != expected {expected_last}"
                        )
                    else:
                        assert len(items) == page_size, f"Page {pg} count {len(items)} != {page_size}"
                    for it in items:
                        val = str(it.get(id_field, ""))
                        assert val and val not in seen_ids, f"Duplicate/missing ID {val!r} on page {pg}"
                        seen_ids.add(val)
                    counts[pg] = len(items)
                return {"total": total, "last_page": last_page, "walked": counts}

            oss_walk = walk_pages("oss_catalog_search", {}, 584, "id")
            sk_walk = walk_pages("skill_catalog_search", {"kind": "skill_md"}, 702, "id")
            plg_walk = walk_pages("skill_catalog_search", {"kind": "agent_plugin"}, 150, "id")
            mcp_all_walk = walk_pages("skill_catalog_search", {"kind": "mcp_all"}, 256, "id")

            mcp_sub_totals: dict[str, int] = {}
            for mk in ("mcp_stdio", "mcp_http", "mcp_sse"):
                mr = self.dispatch(
                    "skill_catalog_search", {"kind": mk, "page": 1, "page_size": 24}
                )["data"]
                t = int(mr.get("total") or 0)
                assert t > 0 and len(mr.get("items") or []) > 0, f"Expected non-empty {mk} catalog"
                mcp_sub_totals[mk] = t
            assert sum(mcp_sub_totals.values()) == mcp_all_walk["total"], (
                f"MCP kind sum {mcp_sub_totals} != mcp_all {mcp_all_walk['total']}"
            )

            self.record(
                "round3.pagination_walk",
                "pass",
                {
                    "oss": oss_walk,
                    "skills": sk_walk,
                    "plugins": plg_walk,
                    "mcp_all": mcp_all_walk,
                    "mcp_kinds": mcp_sub_totals,
                },
            )
        else:
            self.record("round3.pagination_walk", "skip", {"reason": "no_portal_origin"})

        # 3. Bilingual & Synonym Search Verification via UI-Bridge
        search_results: dict[str, dict[str, int]] = {}
        queries = ("企微", "飞书", "Playwright", "RAG", "Trivy", "Context7")
        for q in queries:
            oss_t = int(
                self.dispatch("oss_catalog_search", {"query": q, "page": 1, "page_size": 10})["data"].get("total")
                or 0
            )
            sk_t = int(
                self.dispatch("skill_catalog_search", {"query": q, "page": 1, "page_size": 10})["data"].get("total")
                or 0
            )
            conn_t = int(
                self.dispatch("mcp_platforms_catalog_list", {"query": q})["data"].get("total") or 0
            )
            combined = oss_t + sk_t + conn_t
            search_results[q] = {"oss": oss_t, "skills": sk_t, "connectors": conn_t}
            if self.portal_local_url or q in ("企微", "飞书"):
                assert combined > 0, f"Bilingual/synonym query {q!r} returned 0 hits across all catalogs"
        self.record("round3.bilingual_synonym_search", "pass", search_results)

        # 4. Workspace Isolation Verification
        channel_private_id: str | None = None
        ch = self.connect_channel_workspace()
        if ch is not None:
            _ch_ws, _tok, raw_tpls = ch
            if raw_tpls:
                channel_private_id = str(raw_tpls[0].get("template_id") or "") or None
            self.dispatch("fade_workspace_switch", {"workspace_id": "personal"})

        iso = self.dispatch(
            "fade_template_catalog_query",
            {"workspace_id": "personal", "resource_kind": "dev_template"},
        )["data"]
        templates_list = iso.get("templates") or []
        org_templates_list = iso.get("org_templates") or []
        assert len(org_templates_list) == 0, (
            f"Personal workspace leaked org_templates: {len(org_templates_list)}"
        )
        for item in templates_list:
            entry = item.get("entry") or {}
            rk = str(entry.get("resource_kind") or "")
            tid = str(entry.get("template_id") or "")
            ver = str(entry.get("version") or "").strip()
            scope = str(entry.get("catalog_scope") or "")
            src_scope = str(item.get("source_scope") or "")
            assert rk != "oss_service_template" and not tid.startswith("oss_tpl_"), (
                f"dev_template query leaked OSS template: {tid} ({rk})"
            )
            assert ver != "" and "T0 · v " not in str(entry.get("name") or ""), (
                f"Empty version / T0·v defect in dev_template entry: {entry}"
            )
            assert scope != "org_private" and src_scope != "this_org", (
                f"Personal workspace leaked Channel-private template: {tid}"
            )

        direct_denied = False
        if channel_private_id:
            denied = self.dispatch(
                "fade_template_catalog_query",
                {"workspace_id": "personal", "direct_template_id": channel_private_id},
                expect_ok=False,
            )
            assert denied.get("ok") is False, "Personal workspace MUST deny direct_template_id to Channel template!"
            err_code = (denied.get("error") or {}).get("code", "")
            assert err_code in ("AUTH_SCOPE_VIOLATION", "AuthScopeViolation"), denied
            direct_denied = True

        self.record(
            "round3.workspace_isolation",
            "pass",
            {
                "personal_dev_templates_count": len(templates_list),
                "zero_oss_service_template_leaks": True,
                "zero_channel_private_leaks": True,
                "direct_channel_id_denied": direct_denied,
            },
        )

        # 5. Remaining 4 Canonical Workflow Templates + `app` profile built-in starter
        starters = self.dispatch("template_catalog_official")["data"].get("templates") or []
        app_starter = next(
            (
                s["template_id"]
                for s in starters
                if str(s.get("template_id", "")).startswith("official-app-")
            ),
            None,
        )
        assert app_starter is not None, "Missing official-app-* built-in starter"
        app_dir = self.verify_starter_instantiation(app_starter, "SpotCheck Native App", "r3-app-starter")

        wf_list = self.dispatch("workflow_templates_list", {})["data"].get("items") or []
        wf_by_id = {w.get("template_id"): w for w in wf_list}
        r3_wfs: list[dict[str, Any]] = []
        for wft_id in CANONICAL_WORKFLOWS_ROUND3:
            assert wft_id in wf_by_id, f"Missing canonical workflow template {wft_id}"
            inst = self.dispatch(
                "workflow_template_instantiate",
                {
                    "workspace_id": "personal",
                    "template_id": wft_id,
                    "project_dir": str(app_dir),
                },
            )["data"]
            wf_id = inst["workflow_id"]
            insp = self.dispatch(
                "workflow_inspect",
                {"workflow_id": wf_id, "workspace_id": "personal"},
            )["data"]
            assert int(insp.get("node_count") or 0) >= 2, insp
            assert len(str(insp.get("definition_sha256") or "")) == 64, insp
            self.dispatch("workflow_save", {"definition": insp["workflow"]})
            r3_wfs.append(
                {
                    "template_id": wft_id,
                    "workflow_id": wf_id,
                    "node_count": insp.get("node_count"),
                }
            )

        self.record(
            "round3.remaining_workflows_and_app_starter",
            "pass",
            {"app_starter": app_starter, "workflows": r3_wfs},
        )

    def write_report(self, overall_ok: bool, error_msg: str | None = None) -> None:
        if not self.args.report_path:
            return
        report = {
            "schema": "wpmmcc.template_spotcheck.v1",
            "round": self.round_name,
            "platform": self.platform_label,
            "os": sys.platform,
            "arch": platform.machine(),
            "ok": overall_ok,
            "portal_mode": "[LIVE_PORTAL]" if self.portal_origin else "offline",
            "channel_mode": "[LIVE_CHANNEL]" if (self.channel_origin and self.channel_member) else "disabled",
            "require_live": self.require_live,
            "elapsed_secs": round(time.time() - self.started_at, 2),
            "checks": self.checks,
            "error": error_msg,
        }
        redacted = self.redactor.scrub_obj(report)
        out_path = Path(self.args.report_path)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(redacted, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        self.log("INFO", f"Wrote redacted spot-check report to {out_path}")

    def run(self) -> int:
        overall_ok = False
        err_msg: str | None = None
        try:
            self.start()
            if self.round_name == "round1":
                self.run_round1()
            elif self.round_name == "round2":
                self.run_round2()
            elif self.round_name == "round3":
                self.run_round3()
            else:
                raise ValueError(f"Unsupported round: {self.round_name}")
            self.shutdown_and_verify_zero_orphans()
            overall_ok = True
            self.log(
                "PASS",
                f"All spot-check checks passed for {self.round_name} on {self.platform_label} "
                f"({len(self.checks)} checks recorded)",
            )
            return 0
        except Exception as exc:
            err_msg = self.redactor.scrub_str(f"{type(exc).__name__}: {exc}")
            tb = self.redactor.scrub_str(traceback.format_exc())
            self.record("harness.failure", "fail", {"error": err_msg})
            print(tb, file=sys.stderr, flush=True)
            return 1
        finally:
            try:
                self.write_report(overall_ok, err_msg)
            finally:
                self.cleanup()


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Multi-Round 6-OS Representative Template Spot-Check Suite "
            "(Official Website + Channel Server via real UI-Bridge & CLI)."
        )
    )
    parser.add_argument(
        "--round",
        choices=("round1", "round2", "round3"),
        default="round1",
        help="Spot-check batch round to execute (default: round1).",
    )
    parser.add_argument(
        "--portal-url",
        "--portal-origin",
        dest="portal_origin",
        default=None,
        help="Official Portal origin URL (defaults to env WPMMCC_LIVE_PORTAL_ORIGIN).",
    )
    parser.add_argument(
        "--channel-url",
        "--channel-origin",
        dest="channel_origin",
        default=None,
        help="Channel Server origin URL (defaults to env WPMMCC_LIVE_CHANNEL_ORIGIN).",
    )
    parser.add_argument(
        "--lab-ca-pem",
        dest="lab_ca_pem",
        default=None,
        help="Lab CA PEM string or file path for TLS verification (defaults to env WPMMCC_LIVE_LAB_CA_PEM).",
    )
    parser.add_argument(
        "--portal-pubkey",
        dest="portal_pubkey",
        default=None,
        help="Pinned Official Ed25519 public key base64 (defaults to env WPMMCC_LIVE_PORTAL_PUBKEY).",
    )
    parser.add_argument(
        "--channel-member-json",
        dest="channel_member_json",
        default=None,
        help="Channel member credentials JSON string or file path (defaults to env WPMMCC_LIVE_CHANNEL_MEMBER_JSON).",
    )
    parser.add_argument(
        "--bin-dir",
        dest="bin_dir",
        default=None,
        help="Explicit directory containing compiled wpmmcc-desktop / wpmmcc-dev / wpmmcc-dev-mcp / wpmmcc-workflow-runner binaries.",
    )
    parser.add_argument(
        "--platform-label",
        dest="platform_label",
        default=None,
        help="Platform label for structured report (e.g. linux-x64, macos-arm64, windows-arm64).",
    )
    parser.add_argument(
        "--report-path",
        dest="report_path",
        default=None,
        help="Output path for structured redacted JSON report.",
    )
    live_group = parser.add_mutually_exclusive_group()
    live_group.add_argument(
        "--require-live",
        dest="require_live",
        action="store_true",
        default=None,
        help="Fail hard if live Portal catalog sync is unavailable (auto-enabled when Portal origin is set).",
    )
    live_group.add_argument(
        "--no-require-live",
        dest="require_live",
        action="store_false",
        help="Allow running offline built-in checks without a live Portal origin.",
    )
    parser.add_argument(
        "--keep-temp",
        action="store_true",
        default=False,
        help="Retain temporary workspace & isolated profile directory for debugging (default: clean 100%%).",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    harness = SpotCheckHarness(args)
    return harness.run()


if __name__ == "__main__":
    sys.exit(main())
