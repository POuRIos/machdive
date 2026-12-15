"""Zero-dependency Python client for the MachDive live-video desktop engine."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.request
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
    """High-speed keep-alive HTTP client for MachDive's FoveaStream & ReflexBus daemon."""

    def __init__(
        self,
        port: int = 17420,
        fps: int = 30,
        auto_start: bool = True,
        startup_timeout: float = 8.0,
    ) -> None:
        self.default_port = port
        self.fps = fps
        self.auto_start = auto_start
        self.startup_timeout = startup_timeout
        self._proc: Optional[subprocess.Popen[bytes]] = None
        self._port: Optional[int] = None
        self._token: Optional[str] = None

    def _load_session(self) -> bool:
        path = session_file_path()
        if not path.is_file():
            return False
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            self._port = int(data["port"])
            self._token = str(data["token"])
            return True
        except Exception:
            return False

    def _health_ok(self) -> bool:
        if not self._port:
            return False
        try:
            req = urllib.request.Request(f"http://127.0.0.1:{self._port}/health", method="GET")
            with urllib.request.urlopen(req, timeout=0.8) as resp:
                return resp.status == 200
        except Exception:
            return False

    def ensure_running(self) -> None:
        if self._load_session() and self._health_ok():
            return
        if not self.auto_start:
            raise MachDiveError("MachDive daemon is not running and auto_start=False")

        native = find_native_binary()
        if native:
            cmd = [str(native), "daemon", "--port", str(self.default_port), "--fps", str(self.fps)]
        else:
            cmd = [
                sys.executable,
                "-m",
                "machdive.fallback_daemon",
                "--port",
                str(self.default_port),
                "--fps",
                str(self.fps),
            ]

        creation_flags = 0
        if os.name == "nt":
            creation_flags = getattr(subprocess, "CREATE_NO_WINDOW", 0) | getattr(
                subprocess, "DETACHED_PROCESS", 0
            )

        self._proc = subprocess.Popen(
            cmd,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            creationflags=creation_flags,
        )

        deadline = time.monotonic() + self.startup_timeout
        while time.monotonic() < deadline:
            if self._load_session() and self._health_ok():
                return
            time.sleep(0.08)
        raise MachDiveError("Timed out waiting for MachDive daemon to become healthy")

    def _request(
        self,
        method: str,
        path: str,
        payload: Optional[Dict[str, Any]] = None,
        timeout: float = 15.0,
    ) -> Dict[str, Any]:
        self.ensure_running()
        url = f"http://127.0.0.1:{self._port}{path}"
        headers = {"Authorization": f"Bearer {self._token}"}
        body: Optional[bytes] = None
        if payload is not None:
            body = json.dumps(payload).encode("utf-8")
            headers["Content-Type"] = "application/json"

        req = urllib.request.Request(url, data=body, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            detail = e.read().decode("utf-8", errors="replace")
            raise MachDiveError(f"HTTP {e.code} on {path}: {detail}") from e
        except Exception as e:
            raise MachDiveError(f"Request {path} failed: {e}") from e

    def status(self) -> Dict[str, Any]:
        return self._request("GET", "/status")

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

    def act(
        self,
        steps: List[Dict[str, Any]],
        verify_change: bool = False,
        allow_destructive: bool = False,
        settle_after: bool = True,
        settle_quiet_ms: int = 90,
        return_observation: bool = True,
    ) -> Dict[str, Any]:
        return self._request(
            "POST",
            "/act",
            {
                "steps": steps,
                "verify_change": verify_change,
                "allow_destructive": allow_destructive,
                "settle_after": settle_after,
                "settle_quiet_ms": settle_quiet_ms,
                "return_observation": return_observation,
            },
            timeout=30.0,
        )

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

    def safety(self, action: str, blocklist: Optional[List[str]] = None) -> Dict[str, Any]:
        payload: Dict[str, Any] = {"action": action}
        if blocklist is not None:
            payload["blocklist"] = blocklist
        return self._request("POST", "/safety", payload)

    def stop(self) -> Dict[str, Any]:
        if not (self._load_session() and self._health_ok()):
            return {"ok": True, "message": "not running"}
        try:
            return self._request("POST", "/stop", {})
        except MachDiveError:
            return {"ok": True, "stopping": True}
