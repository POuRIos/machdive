"""Zero-dependency HTTP/1.1 keep-alive (TCP_NODELAY) client for MachDive v3.2.0."""

from __future__ import annotations

import http.client
import json
import os
import secrets
import shutil
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Optional


class MachDiveError(RuntimeError):
    """Raised when the MachDive daemon or binary returns an error."""


def session_file_path() -> Path:
    home = os.environ.get("USERPROFILE") or os.environ.get("HOME") or str(Path.home())
    return Path(home) / ".machdive" / "session.json"


def find_native_binary() -> Optional[Path]:
    """Locates the compiled Rust `machdive` binary if available."""
    exe_name = "machdive.exe" if os.name == "nt" else "machdive"
    env_bin = os.environ.get("MACHDIVE_BIN")
    if env_bin and Path(env_bin).is_file():
        return Path(env_bin)

    which = shutil.which(exe_name) or shutil.which("machdive")
    if which:
        return Path(which)

    repo_root = Path(__file__).resolve().parents[2]
    candidates = [
        repo_root / "target" / "x86_64-pc-windows-gnullvm" / "release" / exe_name,
        repo_root / "target" / "release" / exe_name,
        repo_root / "target" / "debug" / exe_name,
        Path.home() / ".machdive" / "bin" / exe_name,
    ]
    for c in candidates:
        if c.is_file():
            return c
    return None


class MachDiveClient:
    """Persistent HTTP/1.1 keep-alive client for MachDive v3.2.0 (Sentinel Live).

    Security invariant: Admin tokens are NEVER read from `~/.machdive/session.json`.
    Pass `token=` explicitly or set the `MACHDIVE_ADMIN_TOKEN` environment variable.
    By default, `allow_fallback=False` so missing native binaries NEVER silently downgrade
    to the restricted experimental Python fallback.
    """

    def __init__(
        self,
        port: int = 17420,
        fps: int = 60,
        auto_start: bool = True,
        startup_timeout: float = 8.0,
        role: str = "operator",
        token: Optional[str] = None,
        extra_args: Optional[List[str]] = None,
        allow_fallback: bool = False,
        require_native_hooks: bool = False,
        require_strict_audit: bool = False,
    ) -> None:
        self.default_port = port
        self.fps = fps
        self.auto_start = auto_start
        self.startup_timeout = startup_timeout
        self.role = role.strip().lower()
        self._extra_args = list(extra_args or [])
        self.allow_fallback = allow_fallback
        self.require_native_hooks = require_native_hooks
        self.require_strict_audit = require_strict_audit or ("--strict-audit" in self._extra_args)
        if token is None and self.role == "admin":
            env_adm = os.environ.get("MACHDIVE_ADMIN_TOKEN", "").strip()
            token = env_adm if env_adm else None
        self._explicit_token = token
        self._proc: Optional[subprocess.Popen[bytes]] = None
        self._port: Optional[int] = None
        self._token: Optional[str] = token
        self._refresh_token: Optional[str] = None
        self._conn: Optional[http.client.HTTPConnection] = None
        self._lock = threading.Lock()

    def _close_conn(self) -> None:
        if self._conn is not None:
            try:
                self._conn.close()
            except Exception:
                pass
            self._conn = None

    def _get_conn(self, timeout: float = 15.0) -> http.client.HTTPConnection:
        if self._conn is None or self._conn.port != self._port:
            self._close_conn()
            conn = http.client.HTTPConnection("127.0.0.1", self._port, timeout=timeout)
            conn.connect()
            if conn.sock is not None:
                try:
                    conn.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                except OSError:
                    pass
            self._conn = conn
        else:
            self._conn.timeout = timeout
            if self._conn.sock is not None:
                self._conn.sock.settimeout(timeout)
        return self._conn

    def _load_session(self) -> bool:
        path = session_file_path()
        if not path.is_file():
            return False
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            new_port = int(data["port"])
            if self._port != new_port:
                self._close_conn()
            self._port = new_port
            if data.get("refresh_token"):
                self._refresh_token = str(data["refresh_token"])
            if self._explicit_token is not None:
                self._token = self._explicit_token
            elif self.role == "admin":
                # Never load admin tokens from disk.
                return True
            else:
                tokens = data.get("tokens")
                if isinstance(tokens, dict) and tokens.get(self.role):
                    self._token = str(tokens[self.role])
                elif data.get("token"):
                    self._token = str(data["token"])
            return True
        except Exception:
            return False

    def _health_ok(self) -> bool:
        if not self._port:
            return False
        try:
            conn = http.client.HTTPConnection("127.0.0.1", self._port, timeout=0.6)
            conn.request("GET", "/health")
            resp = conn.getresponse()
            resp.read()
            ok = resp.status == 200
            conn.close()
            return ok
        except Exception:
            return False

    def _verify_capabilities(self) -> None:
        if not (self.require_native_hooks or self.require_strict_audit):
            return
        st = self.status()
        if self.require_native_hooks and not st.get("safety", {}).get("hardware_hooks_active", False):
            raise MachDiveError(
                "Connected daemon does not provide active native hardware safety hooks "
                f"(backend={st.get('capture_backend')})"
            )
        if self.require_strict_audit and not (st.get("strict_audit", False) and st.get("audit_wal_active", False)):
            raise MachDiveError(
                "Connected daemon does not provide durable write-ahead --strict-audit guarantees"
            )

    def ensure_running(self) -> None:
        if self._port and self._token and self._conn is not None:
            return
        if self._load_session() and self._health_ok():
            self._verify_capabilities()
            return
        if not self.auto_start:
            raise MachDiveError("MachDive daemon is not running and auto_start=False")

        env = os.environ.copy()
        if self.role == "admin":
            if not self._explicit_token:
                self._explicit_token = secrets.token_hex(32)
                self._token = self._explicit_token
            env["MACHDIVE_ADMIN_TOKEN"] = self._explicit_token

        native = find_native_binary()
        if native:
            cmd = [str(native), "daemon", "--port", str(self.default_port), "--fps", str(self.fps)]
        else:
            if not self.allow_fallback:
                raise MachDiveError(
                    "Native Rust `machdive` binary not found. Refusing silent downgrade to restricted Python fallback "
                    "(pass allow_fallback=True only when reduced experimental capabilities are acceptable)."
                )
            if self.require_native_hooks or self.require_strict_audit:
                raise MachDiveError(
                    "Native Rust `machdive` binary is required for native hardware hooks or --strict-audit WAL; "
                    "Python fallback cannot satisfy these requirements."
                )
            cmd = [
                sys.executable,
                "-m",
                "machdive.fallback_daemon",
                "--port",
                str(self.default_port),
                "--fps",
                str(self.fps),
            ]
        cmd.extend(self._extra_args)

        creation_flags = 0
        if os.name == "nt":
            creation_flags = getattr(subprocess, "CREATE_NO_WINDOW", 0) | getattr(
                subprocess, "DETACHED_PROCESS", 0
            )

        self._proc = subprocess.Popen(
            cmd,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            env=env,
            creationflags=creation_flags,
        )

        deadline = time.monotonic() + self.startup_timeout
        while time.monotonic() < deadline:
            if self._load_session() and self._health_ok():
                self._verify_capabilities()
                return
            time.sleep(0.05)
        raise MachDiveError("Timed out waiting for MachDive daemon to become healthy")

    def refresh_session(self) -> Dict[str, Any]:
        """Renews non-admin tokens via POST /session/refresh using refresh_token from session.json."""
        self._load_session()
        if not self._port or not self._refresh_token:
            raise MachDiveError("No refresh_token available in session.json")
        body = json.dumps({"refresh_token": self._refresh_token}).encode("utf-8")
        conn = http.client.HTTPConnection("127.0.0.1", self._port, timeout=5.0)
        try:
            conn.request(
                "POST",
                "/session/refresh",
                body=body,
                headers={"Content-Type": "application/json", "Connection": "close"},
            )
            resp = conn.getresponse()
            raw = resp.read()
            if resp.status >= 400:
                raise MachDiveError(f"HTTP {resp.status} on /session/refresh: {raw.decode('utf-8', 'replace')}")
            data = json.loads(raw.decode("utf-8"))
        finally:
            conn.close()
        self._refresh_token = data.get("refresh_token", self._refresh_token)
        if self.role != "admin" and self._explicit_token is None:
            key = "observer_token" if self.role == "observer" else "operator_token"
            if data.get(key):
                self._token = str(data[key])
        self._load_session()
        return data

    def _request(
        self,
        method: str,
        path: str,
        payload: Optional[Dict[str, Any]] = None,
        timeout: float = 15.0,
        token_override: Optional[str] = None,
    ) -> Dict[str, Any]:
        with self._lock:
            self.ensure_running()
            use_token = token_override if token_override is not None else self._token
            if not use_token:
                raise MachDiveError(
                    f"Missing bearer token for role='{self.role}'"
                    + (" (set MACHDIVE_ADMIN_TOKEN or pass token=)" if self.role == "admin" else "")
                )
            body: Optional[bytes] = None
            headers = {
                "Authorization": f"Bearer {use_token}",
                "Connection": "keep-alive",
            }
            if payload is not None:
                body = json.dumps(payload).encode("utf-8")
                headers["Content-Type"] = "application/json"

            last_err: Optional[Exception] = None
            refreshed = False
            for attempt in range(2):
                try:
                    conn = self._get_conn(timeout=timeout)
                    conn.request(method, path, body=body, headers=headers)
                    resp = conn.getresponse()
                    raw = resp.read()
                    if resp.status == 401 and not refreshed and self.role != "admin" and token_override is None:
                        refreshed = True
                        try:
                            self.refresh_session()
                            use_token = self._token
                            headers["Authorization"] = f"Bearer {use_token}"
                            continue
                        except Exception:
                            pass
                    if resp.status >= 400:
                        msg = raw.decode("utf-8", errors="replace")
                        if use_token and use_token in msg:
                            msg = msg.replace(use_token, "[REDACTED]")
                        raise MachDiveError(f"HTTP {resp.status} on {path}: {msg}")
                    return json.loads(raw.decode("utf-8"))
                except MachDiveError:
                    raise
                except Exception as exc:
                    last_err = exc
                    self._close_conn()
                    if attempt == 0:
                        if not (self._load_session() and self._health_ok()):
                            break
                        if token_override is None:
                            use_token = self._token
                            headers["Authorization"] = f"Bearer {use_token}"
                        continue
            err_text = str(last_err)
            if use_token and use_token in err_text:
                err_text = err_text.replace(use_token, "[REDACTED]")
            raise MachDiveError(f"Request {path} failed: {err_text}") from None

    def ws_live_url(self, frames: bool = True, fps: int = 30, mode: str = "stream") -> str:
        self.ensure_running()
        f_flag = "1" if frames else "0"
        return f"ws://127.0.0.1:{self._port}/ws/live?frames={f_flag}&fps={fps}&mode={mode}"

    def ws_auth_headers(self) -> Dict[str, str]:
        self.ensure_running()
        return {"Authorization": f"Bearer {self._token}"}

    def create_ws_ticket(self) -> Dict[str, Any]:
        return self._request("POST", "/auth/ws-ticket", {})

    def rotate_session(self) -> Dict[str, Any]:
        res = self._request("POST", "/session/rotate", {})
        if self.role == "admin" and res.get("admin_token"):
            self._explicit_token = str(res["admin_token"])
            self._token = self._explicit_token
        else:
            self._explicit_token = None
        self._load_session()
        return res

    def revoke_session(self) -> Dict[str, Any]:
        return self._request("POST", "/session/revoke", {})

    def status(self) -> Dict[str, Any]:
        return self._request("GET", "/status")

    def audit(self, since_id: int = 0, limit: int = 50) -> Dict[str, Any]:
        return self._request("GET", f"/audit?since_id={since_id}&limit={limit}")

    def request_approval(self, steps: List[Dict[str, Any]], reason: str = "", ttl_secs: int = 60) -> Dict[str, Any]:
        return self._request(
            "POST",
            "/approval/request",
            {"steps": steps, "reason": reason, "ttl_secs": ttl_secs},
        )

    def pending_approvals(self) -> Dict[str, Any]:
        return self._request("GET", "/approval/pending")

    def decide_approval(self, request_id: str, approve: bool = True) -> Dict[str, Any]:
        return self._request("POST", "/approval/decide", {"request_id": request_id, "approve": approve})

    def approval_status(self, request_id: str) -> Dict[str, Any]:
        return self._request("GET", f"/approval/status?request_id={request_id}")

    def observe(
        self,
        mode: str = "foveal",
        scale: float = 0.55,
        quality: int = 78,
        include_elements: bool = False,
        app_filter: Optional[str] = None,
        filmstrip_frames: int = 4,
        filmstrip_seconds: float = 1.5,
        draw_grid: bool = True,
    ) -> Dict[str, Any]:
        return self._request(
            "POST",
            "/observe",
            {
                "mode": mode,
                "scale": scale,
                "quality": quality,
                "include_elements": include_elements,
                "app_filter": app_filter,
                "filmstrip_frames": filmstrip_frames,
                "filmstrip_seconds": filmstrip_seconds,
                "draw_grid": draw_grid,
            },
        )

    def watch(
        self,
        event: str = "settle",
        timeout_ms: int = 3000,
        quiet_ms: int = 90,
        region: Optional[Dict[str, int]] = None,
    ) -> Dict[str, Any]:
        return self._request(
            "POST",
            "/watch",
            {
                "event": event,
                "timeout_ms": timeout_ms,
                "quiet_ms": quiet_ms,
                "region": region,
            },
            timeout=(timeout_ms / 1000.0) + 5.0,
        )

    def reflex(
        self,
        trigger: Dict[str, Any],
        then_steps: List[Dict[str, Any]],
        timeout_ms: int = 5000,
        allow_destructive: bool = False,
        max_fires: int = 1,
        return_observation: bool = False,
    ) -> Dict[str, Any]:
        return self._request(
            "POST",
            "/reflex",
            {
                "trigger": trigger,
                "then_steps": then_steps,
                "timeout_ms": timeout_ms,
                "allow_destructive": allow_destructive,
                "max_fires": max_fires,
                "return_observation": return_observation,
            },
            timeout=(timeout_ms / 1000.0) + 10.0,
        )

    def events(self, since_id: int = 0, limit: int = 40) -> Dict[str, Any]:
        return self._request("GET", f"/events?since_id={since_id}&limit={limit}")

    def act(
        self,
        steps: List[Dict[str, Any]],
        verify_change: bool = False,
        allow_destructive: bool = False,
        approval_token: Optional[str] = None,
        settle_after: bool = False,
        settle_quiet_ms: int = 90,
        return_observation: bool = False,
    ) -> Dict[str, Any]:
        payload: Dict[str, Any] = {
            "steps": steps,
            "verify_change": verify_change,
            "allow_destructive": allow_destructive,
            "settle_after": settle_after,
            "settle_quiet_ms": settle_quiet_ms,
            "return_observation": return_observation,
        }
        if approval_token is not None:
            payload["approval_token"] = approval_token
        return self._request("POST", "/act", payload, timeout=30.0)

    def clip(
        self,
        seconds: float = 2.0,
        fps: int = 30,
        out_path: Optional[str] = None,
    ) -> Dict[str, Any]:
        return self._request(
            "POST",
            "/clip",
            {"seconds": seconds, "fps": fps, "out_path": out_path},
            timeout=30.0,
        )

    def windows(self) -> Dict[str, Any]:
        return self._request("GET", "/windows")

    def elements(self, app: Optional[str] = None) -> Dict[str, Any]:
        q = f"?app={app}" if app else ""
        return self._request("GET", f"/elements{q}")

    def hud(self, action: str, **kwargs: Any) -> Dict[str, Any]:
        return self._request("POST", "/hud", {"action": action, **kwargs})

    def safety(
        self,
        action: str = "status",
        blocklist: Optional[List[str]] = None,
        allowlist: Optional[List[str]] = None,
        privacy_mode: Optional[str] = None,
    ) -> Dict[str, Any]:
        payload: Dict[str, Any] = {"action": action}
        if blocklist is not None:
            payload["blocklist"] = blocklist
        if allowlist is not None:
            payload["allowlist"] = allowlist
        if privacy_mode is not None:
            payload["privacy_mode"] = privacy_mode
        return self._request("POST", "/safety", payload)

    def reconcile_audit(
        self,
        tx_id: str,
        confirmed_outcome: str,
        note: str = "",
    ) -> Dict[str, Any]:
        """Admin-only explicit reconciliation of an unresolved strict-audit WAL transaction."""
        return self._request(
            "POST",
            "/audit/reconcile",
            {"tx_id": tx_id, "confirmed_outcome": confirmed_outcome, "note": note},
        )

    def voice_tool_call(self, name: str, arguments: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """Executes a validated voice provider tool call through MachDive's Operator-capped router."""
        return self._request(
            "POST",
            "/voice/tool-call",
            {"name": name, "arguments": arguments or {}},
        )

    def record_voice_turn(
        self,
        speaker: str,
        text: str,
        mode: str = "voice",
        intent: Optional[str] = None,
        requires_approval: bool = False,
        approval_request_id: Optional[str] = None,
        executed_steps: Optional[int] = None,
    ) -> Dict[str, Any]:
        """Records a provider-transcribed turn into MachDive's unified ConversationStore."""
        payload: Dict[str, Any] = {
            "speaker": speaker,
            "mode": mode,
            "text": text,
            "requires_approval": requires_approval,
        }
        if intent is not None:
            payload["intent"] = intent
        if approval_request_id is not None:
            payload["approval_request_id"] = approval_request_id
        if executed_steps is not None:
            payload["executed_steps"] = executed_steps
        return self._request("POST", "/voice/turn", payload)

    def create_provider_ephemeral(
        self,
        provider: str,
        model: Optional[str] = None,
        voice: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Mints a short-lived ephemeral token for OpenAI Realtime GA or Gemini Live."""
        payload: Dict[str, Any] = {"provider": provider}
        if model is not None:
            payload["model"] = model
        if voice is not None:
            payload["voice"] = voice
        return self._request("POST", "/voice/provider/ephemeral", payload)

    def interact(
        self,
        text: str,
        mode: str = "typed",
        execute: bool = True,
        observe_context: bool = True,
        approval_token: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Unified typed or voice conversational turn sharing the same session and safety engine."""
        payload: Dict[str, Any] = {
            "text": text,
            "mode": mode,
            "execute": execute,
            "observe_context": observe_context,
        }
        if approval_token is not None:
            payload["approval_token"] = approval_token
        return self._request("POST", "/interact", payload)

    def conversation(self, since_id: int = 0, limit: int = 50) -> Dict[str, Any]:
        return self._request("GET", f"/conversation?since_id={int(since_id)}&limit={int(limit)}")

    def voice_status(self) -> Dict[str, Any]:
        return self._request("GET", "/voice/status")

    def voice_config(
        self,
        tts_enabled: Optional[bool] = None,
        barge_in_enabled: Optional[bool] = None,
        language: Optional[str] = None,
        speech_rate: Optional[float] = None,
    ) -> Dict[str, Any]:
        payload: Dict[str, Any] = {}
        if tts_enabled is not None:
            payload["tts_enabled"] = tts_enabled
        if barge_in_enabled is not None:
            payload["barge_in_enabled"] = barge_in_enabled
        if language is not None:
            payload["language"] = language
        if speech_rate is not None:
            payload["speech_rate"] = speech_rate
        return self._request("POST", "/voice/config", payload)

    def stop(self) -> Dict[str, Any]:
        if not (self._load_session() and self._health_ok()):
            self._close_conn()
            if self._proc is not None and self._proc.poll() is None:
                self._proc.terminate()
                try:
                    self._proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    self._proc.kill()
            return {"ok": True, "message": "not running"}
        admin_tok = self._explicit_token or os.environ.get("MACHDIVE_ADMIN_TOKEN")
        try:
            res = self._request("POST", "/stop", {}, token_override=admin_tok)
            self._close_conn()
            return res
        except MachDiveError:
            self._close_conn()
            return {"ok": True, "stopping": True}
        finally:
            if self._proc is not None and self._proc.poll() is None:
                try:
                    self._proc.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    self._proc.terminate()
