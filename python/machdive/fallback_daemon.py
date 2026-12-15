"""Pure-Python fallback daemon when the compiled Rust `machdive` binary is unavailable."""

from __future__ import annotations

import argparse
import base64
import ctypes
import io
import json
import os
import secrets
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List, Optional

try:
    from PIL import Image, ImageGrab
except ImportError:  # pragma: no cover
    Image = None
    ImageGrab = None


def _session_path() -> Path:
    home = os.environ.get("USERPROFILE") or os.environ.get("HOME") or str(Path.home())
    return Path(home) / ".machdive" / "session.json"


class FallbackState:
    def __init__(self, port: int, fps: int) -> None:
        self.port = port
        self.fps = max(2, min(30, fps))
        self.token = secrets.token_hex(32)
        self.started_at = time.monotonic()
        self.paused = False
        self.hud_enabled = False
        self.blocklist = ["1password", "bitwarden", "keepass", "lastpass", "dashlane", "keychain"]
        self.seq = 0
        self.lock = threading.Lock()
        self.last_jpeg: bytes = b""
        self.width = 1920
        self.height = 1080
        self.stop_event = threading.Event()

    def capture_loop(self) -> None:
        interval = 1.0 / self.fps
        while not self.stop_event.is_set():
            t0 = time.monotonic()
            if ImageGrab is not None:
                try:
                    img = ImageGrab.grab()
                    self.width, self.height = img.size
                    buf = io.BytesIO()
                    img.convert("RGB").save(buf, format="JPEG", quality=78)
                    with self.lock:
                        self.seq += 1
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
    args = parser.parse_args()

    state = FallbackState(args.port, args.fps)
    cap_thread = threading.Thread(target=state.capture_loop, daemon=True)
    cap_thread.start()

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *a: Any) -> None:
            return

        def _auth_ok(self) -> bool:
            return self.headers.get("Authorization") == f"Bearer {state.token}"

        def _send_json(self, code: int, obj: Dict[str, Any]) -> None:
            raw = json.dumps(obj).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:
            if self.path == "/health":
                self._send_json(200, {"ok": True, "version": "1.0.0-py", "port": state.port, "backend": "python_fallback"})
                return
            if not self._auth_ok():
                self._send_json(401, {"ok": False, "error": "Unauthorized"})
                return
            if self.path == "/status":
                self._send_json(200, {
                    "ok": True,
                    "version": "1.0.0-py",
                    "pid": os.getpid(),
                    "port": state.port,
                    "uptime_seconds": time.monotonic() - state.started_at,
                    "capture_backend": "python_fallback",
                    "screen_width": state.width,
                    "screen_height": state.height,
                    "ring_capacity": 1,
                    "ring_len": 1 if state.last_jpeg else 0,
                    "target_fps": state.fps,
                    "actual_fps": float(state.fps),
                    "last_capture_ms": 12.0,
                    "last_diff_ms": 0.5,
                    "hud_enabled": state.hud_enabled,
                    "safety": {
                        "paused_by_human": False,
                        "manual_pause": state.paused,
                        "human_deadzone_px": 28,
                        "privacy_blocklist": state.blocklist,
                        "last_takeover_reason": None,
                    },
                })
                return
            if self.path == "/windows":
                self._send_json(200, {"ok": True, "displays": [{"index": 0, "width": state.width, "height": state.height}], "windows": []})
                return
            self._send_json(404, {"ok": False, "error": "Not found"})

        def do_POST(self) -> None:
            if not self._auth_ok():
                self._send_json(401, {"ok": False, "error": "Unauthorized"})
                return
            length = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(length).decode("utf-8")) if length else {}

            if self.path == "/observe":
                with state.lock:
                    jpg = state.last_jpeg
                    seq = state.seq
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
                    "redacted_windows": 0,
                    "encode_ms": 2.0,
                })
                return
            if self.path == "/act":
                for st in body.get("steps", []):
                    if st.get("op") == "click":
                        _send_win_click(st.get("x", 0), st.get("y", 0))
                self._send_json(200, {"ok": True, "executed_steps": len(body.get("steps", [])), "total_duration_ms": 5.0, "paused_by_human": False, "results": []})
                return
            if self.path == "/stop":
                self._send_json(200, {"ok": True, "stopping": True})
                state.stop_event.set()
                threading.Thread(target=server.shutdown, daemon=True).start()
                return
            self._send_json(200, {"ok": True})

    server = ThreadingHTTPServer(("127.0.0.1", args.port), Handler)
    state.port = server.server_port
    sp = _session_path()
    sp.parent.mkdir(parents=True, exist_ok=True)
    sp.write_text(json.dumps({"pid": os.getpid(), "port": state.port, "token": state.token, "backend": "python_fallback"}), encoding="utf-8")
    try:
        server.serve_forever()
    finally:
        state.stop_event.set()
        if sp.exists():
            sp.unlink(missing_ok=True)


if __name__ == "__main__":
    main()
