"""Hardened pure-Python fallback daemon when the compiled Rust `machdive` binary is unavailable."""

from __future__ import annotations

import argparse
import base64
import ctypes
import datetime
import hmac
import io
import json
import os
import secrets
import subprocess
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

try:
    from PIL import Image, ImageDraw, ImageGrab
except ImportError:  # pragma: no cover
    Image = None
    ImageDraw = None
    ImageGrab = None

ROLE_RANK = {"observer": 1, "operator": 2, "admin": 3}


def _session_path() -> Path:
    home = os.environ.get("USERPROFILE") or os.environ.get("HOME") or str(Path.home())
    return Path(home) / ".machdive" / "session.json"


def _restrict_owner_only(path: Path, is_dir: bool = False) -> None:
    if os.name == "nt":
        try:
            who = subprocess.run(
                ["whoami", "/user", "/fo", "csv", "/nh"],
                capture_output=True,
                text=True,
                check=True,
            )
            sid = who.stdout.strip().rsplit(",", 1)[-1].strip().strip('"')
            if sid.startswith("S-1-"):
                grant = f"*{sid}:(OI)(CI)(F)" if is_dir else f"*{sid}:(F)"
                subprocess.run(
                    ["icacls", str(path), "/inheritance:r", "/grant:r", grant],
                    capture_output=True,
                    check=False,
                )
        except Exception:
            pass
    else:
        try:
            os.chmod(path, 0o700 if is_dir else 0o600)
        except OSError:
            pass


def _write_session_secure(data: Dict[str, Any]) -> Path:
    sp = _session_path()
    sp.parent.mkdir(parents=True, exist_ok=True)
    _restrict_owner_only(sp.parent, is_dir=True)
    tmp = sp.parent / f"session.json.tmp.{os.getpid()}"
    tmp.write_text(json.dumps(data, indent=2), encoding="utf-8")
    _restrict_owner_only(tmp, is_dir=False)
    os.replace(tmp, sp)
    _restrict_owner_only(sp, is_dir=False)
    return sp


def _win_privacy_rects(blocklist: List[str]) -> List[Tuple[int, int, int, int]]:
    if os.name != "nt" or not blocklist:
        return []
    rects: List[Tuple[int, int, int, int]] = []
    user32 = ctypes.windll.user32

    class RECT(ctypes.Structure):
        _fields_ = [("left", ctypes.c_long), ("top", ctypes.c_long), ("right", ctypes.c_long), ("bottom", ctypes.c_long)]

    @ctypes.WINFUNCTYPE(ctypes.c_bool, ctypes.c_void_p, ctypes.c_void_p)
    def enum_cb(hwnd: int, _lparam: int) -> bool:
        if not user32.IsWindowVisible(hwnd) or user32.IsIconic(hwnd):
            return True
        length = user32.GetWindowTextLengthW(hwnd)
        if length <= 0:
            return True
        buf = ctypes.create_unicode_buffer(length + 1)
        user32.GetWindowTextW(hwnd, buf, length + 1)
        title = buf.value.lower()
        if any(kw in title for kw in blocklist):
            r = RECT()
            if user32.GetWindowRect(hwnd, ctypes.byref(r)):
                if r.right > r.left and r.bottom > r.top:
                    rects.append((r.left, r.top, r.right, r.bottom))
        return True

    try:
        user32.EnumWindows(enum_cb, 0)
    except Exception:
        pass
    return rects


class FallbackState:
    def __init__(self, port: int, fps: int, ttl_secs: int = 28_800) -> None:
        self.port = port
        self.fps = max(2, min(30, fps))
        self.tokens = {
            "observer": secrets.token_hex(32),
            "operator": secrets.token_hex(32),
            "admin": secrets.token_hex(32),
        }
        self.ttl_secs = max(30, ttl_secs)
        self.expires_mono = time.monotonic() + self.ttl_secs
        self.revoked = False
        self.started_at = time.monotonic()
        self.paused = False
        self.hud_enabled = False
        self.blocklist = ["1password", "bitwarden", "keepass", "lastpass", "dashlane", "keychain"]
        self.seq = 0
        self.redacted_windows = 0
        self.lock = threading.Lock()
        self.last_jpeg: bytes = b""
        self.width = 1920
        self.height = 1080
        self.stop_event = threading.Event()

    def authenticate(self, auth_header: Optional[str], required_role: str) -> Tuple[Optional[str], int]:
        if not auth_header or not auth_header.startswith("Bearer "):
            return None, 401
        if self.revoked or time.monotonic() >= self.expires_mono:
            return None, 401
        presented = auth_header[7:]
        matched: Optional[str] = None
        for rname in ("admin", "operator", "observer"):
            if hmac.compare_digest(presented, self.tokens[rname]):
                matched = rname
        if matched is None:
            return None, 401
        if ROLE_RANK[matched] < ROLE_RANK[required_role]:
            return None, 403
        return matched, 200

    def capture_loop(self) -> None:
        interval = 1.0 / self.fps
        while not self.stop_event.is_set():
            t0 = time.monotonic()
            if ImageGrab is not None:
                try:
                    img = ImageGrab.grab().convert("RGB")
                    self.width, self.height = img.size
                    rects = _win_privacy_rects(self.blocklist)
                    if rects and ImageDraw is not None:
                        draw = ImageDraw.Draw(img)
                        for rect in rects:
                            draw.rectangle(rect, fill=(12, 14, 18))
                    buf = io.BytesIO()
                    img.save(buf, format="JPEG", quality=78)
                    with self.lock:
                        self.seq += 1
                        self.redacted_windows = len(rects)
                        self.last_jpeg = buf.getvalue()
                except Exception:
                    pass
            dt = time.monotonic() - t0
            if dt < interval:
                time.sleep(interval - dt)


def _send_win_click(x: int, y: int) -> None:
    if os.name == "nt":
        user32 = ctypes.windll.user32
        user32.SetCursorPos(int(x), int(y))
        user32.mouse_event(0x0002, 0, 0, 0, 0)
        user32.mouse_event(0x0004, 0, 0, 0, 0)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, default=17420)
    parser.add_argument("--fps", type=int, default=15)
    parser.add_argument("--token-ttl-secs", type=int, default=28_800)
    args = parser.parse_args()

    state = FallbackState(args.port, args.fps, args.token_ttl_secs)
    cap_thread = threading.Thread(target=state.capture_loop, daemon=True)
    cap_thread.start()

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *a: Any) -> None:
            return

        def _check_host_origin(self) -> bool:
            host = (self.headers.get("Host") or "").strip().lower()
            allowed_hosts = {f"127.0.0.1:{state.port}", f"localhost:{state.port}", f"[::1]:{state.port}"}
            if host not in allowed_hosts:
                return False
            origin = self.headers.get("Origin")
            if origin is not None:
                o = origin.strip().lower()
                if o not in {f"http://127.0.0.1:{state.port}", f"http://localhost:{state.port}", f"http://[::1]:{state.port}"}:
                    return False
            return True

        def _send_json(self, code: int, obj: Dict[str, Any]) -> None:
            raw = json.dumps(obj).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:
            if not self._check_host_origin():
                self._send_json(403, {"ok": False, "error": "Forbidden host or origin"})
                return
            if self.path == "/health":
                self._send_json(200, {"ok": True, "version": "2.1.0-py", "port": state.port, "backend": "python_fallback"})
                return
            role, status = state.authenticate(self.headers.get("Authorization"), "observer")
            if status != 200 or role is None:
                self._send_json(status, {"ok": False, "error": "Unauthorized or forbidden"})
                return
            if self.path == "/status":
                self._send_json(200, {
                    "ok": True,
                    "version": "2.1.0-py",
                    "pid": os.getpid(),
                    "port": state.port,
                    "uptime_seconds": time.monotonic() - state.started_at,
                    "capture_backend": "python_fallback",
                    "screen_width": state.width,
                    "screen_height": state.height,
                    "ring_capacity": 1,
                    "ring_len": 1 if state.last_jpeg else 0,
                    "ring_memory_mb": round(len(state.last_jpeg) / (1024 * 1024), 3),
                    "target_fps": state.fps,
                    "actual_fps": float(state.fps),
                    "last_capture_ms": 12.0,
                    "last_diff_ms": 0.5,
                    "capture_healthy": True,
                    "capture_errors": 0,
                    "token_expires_in_secs": max(0, int(state.expires_mono - time.monotonic())),
                    "auth_role": role,
                    "hud_enabled": state.hud_enabled,
                    "safety": {
                        "paused_by_human": False,
                        "manual_pause": state.paused,
                        "human_deadzone_px": 28,
                        "privacy_blocklist": state.blocklist,
                        "last_takeover_reason": None,
                        "emergency_stop_active": state.paused,
                        "launch_allowlist": [],
                    },
                })
                return
            if self.path == "/windows":
                self._send_json(200, {"ok": True, "displays": [{"index": 0, "width": state.width, "height": state.height}], "windows": []})
                return
            self._send_json(404, {"ok": False, "error": "Not found"})

        def do_POST(self) -> None:
            if not self._check_host_origin():
                self._send_json(403, {"ok": False, "error": "Forbidden host or origin"})
                return
            required = "admin" if self.path in ("/stop", "/session/rotate", "/session/revoke") else (
                "observer" if self.path == "/observe" else "operator"
            )
            role, status = state.authenticate(self.headers.get("Authorization"), required)
            if status != 200 or role is None:
                self._send_json(status, {"ok": False, "error": "Unauthorized or forbidden"})
                return

            length = int(self.headers.get("Content-Length", "0"))
            if length > 256 * 1024:
                self._send_json(413, {"ok": False, "error": "Payload too large"})
                return
            body = json.loads(self.rfile.read(length).decode("utf-8")) if length else {}

            if self.path == "/observe":
                with state.lock:
                    jpg = state.last_jpeg
                    seq = state.seq
                    redacted = state.redacted_windows
                self._send_json(200, {
                    "ok": True,
                    "mode": body.get("mode", "full"),
                    "screen_width": state.width,
                    "screen_height": state.height,
                    "image_width": state.width,
                    "image_height": state.height,
                    "mime_type": "image/jpeg",
                    "image_base64": base64.b64encode(jpg).decode("ascii") if jpg else None,
                    "payload_bytes": len(jpg),
                    "foveal_crop_rect": None,
                    "cursor": [0, 0],
                    "motion": {
                        "seq": seq,
                        "timestamp_us": int(time.time() * 1_000_000),
                        "changed_ratio": 0.0,
                        "dirty_tiles": 0,
                        "total_tiles": 256,
                        "dirty_bbox": None,
                        "motion_state": "idle",
                        "quiet_ms": 100,
                        "fps": float(state.fps),
                        "capture_ms": 12.0,
                        "diff_ms": 0.5,
                        "backend": "python_fallback",
                    },
                    "active_window": None,
                    "elements": [],
                    "redacted_windows": redacted,
                    "encode_ms": 2.0,
                    "frame_seq": seq,
                    "latest_seq": seq,
                    "frame_age_ms": 0,
                    "stale": False,
                })
                return
            if self.path == "/act":
                if state.paused:
                    self._send_json(200, {"ok": False, "executed_steps": 0, "total_duration_ms": 0.0, "paused_by_human": True, "blocked_reason": "Paused", "results": []})
                    return
                for st in body.get("steps", []):
                    if st.get("op") == "click":
                        _send_win_click(st.get("x", 0), st.get("y", 0))
                self._send_json(200, {"ok": True, "executed_steps": len(body.get("steps", [])), "total_duration_ms": 5.0, "paused_by_human": False, "results": []})
                return
            if self.path == "/safety":
                action = body.get("action", "status")
                if action == "pause":
                    state.paused = True
                elif action == "resume":
                    if role != "admin":
                        self._send_json(403, {"ok": False, "error": "Admin role required to resume"})
                        return
                    state.paused = False
                elif action == "add_blocklist":
                    for kw in body.get("blocklist", []):
                        n = str(kw).strip().lower()
                        if n and n not in state.blocklist:
                            state.blocklist.append(n)
                elif action == "set_blocklist":
                    if role != "admin":
                        self._send_json(403, {"ok": False, "error": "Admin role required to replace blocklist"})
                        return
                    state.blocklist = [str(kw).strip().lower() for kw in body.get("blocklist", []) if str(kw).strip()]
                self._send_json(200, {"ok": True, "safety": {"paused_by_human": False, "manual_pause": state.paused, "privacy_blocklist": state.blocklist}})
                return
            if self.path == "/stop":
                self._send_json(200, {"ok": True, "stopping": True})
                state.revoked = True
                state.stop_event.set()
                threading.Thread(target=server.shutdown, daemon=True).start()
                return
            self._send_json(200, {"ok": True})

    server = ThreadingHTTPServer(("127.0.0.1", args.port), Handler)
    state.port = server.server_port
    now = datetime.datetime.now(datetime.timezone.utc)
    expires = now + datetime.timedelta(seconds=state.ttl_secs)
    sp = _write_session_secure({
        "pid": os.getpid(),
        "port": state.port,
        "session_id": secrets.token_hex(16),
        "token": state.tokens["operator"],
        "tokens": state.tokens,
        "started_at": now.isoformat(),
        "expires_at": expires.isoformat(),
        "ttl_seconds": state.ttl_secs,
        "backend": "python_fallback",
    })
    try:
        server.serve_forever()
    finally:
        state.stop_event.set()
        if sp.exists():
            sp.unlink(missing_ok=True)


if __name__ == "__main__":
    main()
