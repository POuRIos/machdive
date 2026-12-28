"""Restricted, experimental pure-Python fallback daemon (MachDive v3.2.5).

IMPORTANT:
- This fallback does NOT provide native WGC 60 FPS capture, WH_KEYBOARD_LL/WH_MOUSE_LL
  hardware hooks, or durable write-ahead `--strict-audit` guarantees.
- It is explicitly classified as `experimental_restricted_fallback`.
- Requesting `--strict-audit` fails startup immediately with a non-zero exit code.
- Unsupported `/act` operations are rejected preflight with HTTP 501 (never false success).
- Privacy enumeration failures fail closed (suppressing unredacted frames with HTTP 503).
"""

from __future__ import annotations

import argparse
import base64
import ctypes
import datetime
import hashlib
import hmac
import io
import json
import os
import secrets
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import parse_qs, urlparse

try:
    from PIL import Image, ImageDraw, ImageGrab
except ImportError:  # pragma: no cover
    Image = None
    ImageDraw = None
    ImageGrab = None

ROLE_RANK = {"observer": 1, "operator": 2, "admin": 3}
MAX_PRIVACY_MASK_AGE_SECS = 0.25

SUPPORTED_OPS = (
    {"sleep", "move", "click", "rclick", "dblclick"}
    if os.name == "nt"
    else {"sleep"}
)

DEFAULT_PRIVACY_BLOCKLIST = [
    "1password", "bitwarden", "keepass", "lastpass", "dashlane", "keychain",
    "enpass", "nordpass", "proton pass", "roboform", "authenticator", "authy",
    "metamask", "ledger live", "trezor", "exodus", "phantom", "online banking",
    "netbanking", "incognito", "inprivate", "private browsing", "credential manager",
    ".env", "id_rsa", "private key", "secret",
]

DESTRUCTIVE_SETS = [
    {"alt", "f4"},
    {"shift", "delete"},
    {"win", "r"},
    {"ctrl", "alt", "delete"},
    {"ctrl", "shift", "escape"},
    {"win", "l"},
    {"win", "x"},
    {"ctrl", "alt", "end"},
]


def _canonical_key(tok: str) -> str:
    k = tok.strip().lower()
    aliases = {
        "control": "ctrl", "lctrl": "ctrl", "rctrl": "ctrl",
        "menu": "alt", "lalt": "alt", "ralt": "alt",
        "lshift": "shift", "rshift": "shift",
        "super": "win", "meta": "win", "lwin": "win", "rwin": "win",
        "del": "delete", "esc": "escape", "return": "enter",
    }
    return aliases.get(k, k)


def _steps_fingerprint(steps: List[Dict[str, Any]]) -> str:
    raw = json.dumps(steps, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _has_destructive_step(steps: List[Dict[str, Any]]) -> bool:
    held: set[str] = set()
    for st in steps:
        op = st.get("op")
        if op in ("close_window", "launch"):
            return True
        if op == "press":
            keys = {_canonical_key(p) for p in str(st.get("combo", "")).split("+") if p.strip()}
            if any(d.issubset(keys | held) for d in DESTRUCTIVE_SETS):
                return True
        elif op == "key_down":
            ck = _canonical_key(str(st.get("key", "")))
            if ck:
                held.add(ck)
            if any(d.issubset(held) for d in DESTRUCTIVE_SETS):
                return True
        elif op == "key_up":
            held.discard(_canonical_key(str(st.get("key", ""))))
    return False


def _session_path() -> Path:
    home = os.environ.get("USERPROFILE") or os.environ.get("HOME") or str(Path.home())
    return Path(home) / ".machdive" / "session.json"


def _preview_action_steps(steps: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    held: set[str] = set()
    previews: List[Dict[str, Any]] = []
    for idx, st in enumerate(steps):
        op = str(st.get("op", ""))
        sensitive = op in ("launch", "close_window", "type", "paste")
        details = dict(st)
        details.pop("op", None)
        if op == "press":
            keys = {_canonical_key(p) for p in str(st.get("combo", "")).split("+") if p.strip()}
            if any(d.issubset(keys | held) for d in DESTRUCTIVE_SETS):
                sensitive = True
        elif op == "key_down":
            ck = _canonical_key(str(st.get("key", "")))
            if ck:
                held.add(ck)
            if any(d.issubset(held) for d in DESTRUCTIVE_SETS):
                sensitive = True
        elif op == "key_up":
            held.discard(_canonical_key(str(st.get("key", ""))))
        if op in ("type", "paste"):
            text = str(details.get("text", ""))
            details["text"] = text
            details["text_len"] = len(text)
            details["text_bytes"] = len(text.encode("utf-8"))
            details["text_sha256"] = hashlib.sha256(text.encode("utf-8")).hexdigest()
            details["truncated"] = False
            excerpt = text if len(text) <= 80 else f"{text[:80]}... ({len(text)} chars)"
            extra = {k: v for k, v in details.items() if k not in ("text", "text_sha256")}
            summary = f"{op} text={excerpt!r} {json.dumps(extra, ensure_ascii=False)}"
        else:
            summary = f"{op} {json.dumps(details, ensure_ascii=False)}" if details else op
        previews.append({
            "index": idx,
            "op": op,
            "sensitive": sensitive,
            "summary": summary[:240],
            "details": details,
        })
    return previews


def _restrict_owner_only(path: Path, is_dir: bool = False) -> None:
    if os.name == "nt":
        who = subprocess.run(
            ["whoami", "/user", "/fo", "csv", "/nh"],
            capture_output=True,
            text=True,
            check=True,
        )
        sid = who.stdout.strip().rsplit(",", 1)[-1].strip().strip('"')
        if not sid.startswith("S-1-"):
            raise RuntimeError("Could not parse current user SID for ACL restriction")
        grant = f"*{sid}:(OI)(CI)(F)" if is_dir else f"*{sid}:(F)"
        res = subprocess.run(
            ["icacls", str(path), "/inheritance:r", "/grant:r", grant],
            capture_output=True,
            text=True,
            check=False,
        )
        if res.returncode != 0:
            raise RuntimeError(f"icacls failed: {res.stderr.strip() or res.stdout.strip()}")
    else:
        os.chmod(path, 0o700 if is_dir else 0o600)
        mode = path.stat().st_mode & 0o777
        if (mode & 0o077) != 0:
            raise RuntimeError(f"Failed to enforce owner-only mode on {path}: got {oct(mode)}")


def _write_session_secure(data: Dict[str, Any]) -> Path:
    sp = _session_path()
    sp.parent.mkdir(parents=True, exist_ok=True)
    _restrict_owner_only(sp.parent, is_dir=True)
    tmp = sp.parent / f"session.json.tmp.{os.getpid()}.{secrets.token_hex(6)}"
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        _restrict_owner_only(tmp, is_dir=False)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(json.dumps(data, indent=2))
            f.flush()
            os.fsync(f.fileno())
    except Exception:
        try:
            os.close(fd)
        except OSError:
            pass
        tmp.unlink(missing_ok=True)
        raise
    os.replace(tmp, sp)
    _restrict_owner_only(sp, is_dir=False)
    return sp


def _win_privacy_rects(blocklist: List[str]) -> List[Tuple[int, int, int, int]]:
    """Enumerates visible sensitive windows on Windows.

    FAIL-CLOSED: Raises RuntimeError if EnumWindows fails rather than returning `[]`.
    """
    if os.name != "nt":
        return []
    if not blocklist:
        return []
    rects: List[Tuple[int, int, int, int]] = []
    enum_errors: List[str] = []
    user32 = ctypes.windll.user32

    class RECT(ctypes.Structure):
        _fields_ = [
            ("left", ctypes.c_long),
            ("top", ctypes.c_long),
            ("right", ctypes.c_long),
            ("bottom", ctypes.c_long),
        ]

    @ctypes.WINFUNCTYPE(ctypes.c_bool, ctypes.c_void_p, ctypes.c_void_p)
    def enum_cb(hwnd: int, _lparam: int) -> bool:
        try:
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
                if not user32.GetWindowRect(hwnd, ctypes.byref(r)):
                    enum_errors.append("GetWindowRect failed for sensitive window")
                    return False
                if r.right > r.left and r.bottom > r.top:
                    rects.append((r.left - 16, r.top - 16, r.right + 16, r.bottom + 16))
        except Exception as exc:
            enum_errors.append(str(exc))
            return False
        return True

    ok = user32.EnumWindows(enum_cb, 0)
    if enum_errors:
        raise RuntimeError(f"Privacy window enumeration failed: {enum_errors[0]}")
    if not ok:
        raise RuntimeError("Win32 EnumWindows returned false")
    return rects


def _validate_coord(x: Any, y: Any) -> Tuple[int, int]:
    if not isinstance(x, (int, float)) or not isinstance(y, (int, float)):
        raise ValueError("Coordinates x and y must be numeric")
    ix, iy = int(x), int(y)
    if ix < -16384 or ix > 32768 or iy < -16384 or iy > 32768:
        raise ValueError(f"Coordinate ({ix}, {iy}) is out of allowed desktop bounds")
    return ix, iy


def _validate_batch_preflight(steps: Any) -> Tuple[List[Dict[str, Any]], List[str]]:
    """Validates schema, limits, and coordinates for the entire batch before side effects.

    Returns `(validated_steps, unsupported_ops)`. Raises `ValueError` for malformed requests.
    """
    if not isinstance(steps, list) or not steps:
        raise ValueError("steps must be a non-empty list")
    if len(steps) > 64:
        raise ValueError("Maximum 64 steps per batch")
    unsupported: List[str] = []
    out: List[Dict[str, Any]] = []
    for idx, st in enumerate(steps):
        if not isinstance(st, dict):
            raise ValueError(f"steps[{idx}] must be an object")
        op = st.get("op")
        if not isinstance(op, str) or not op.strip():
            raise ValueError(f"steps[{idx}].op must be a non-empty string")
        op_n = op.strip().lower()
        if op_n in ("move", "click", "rclick", "dblclick"):
            _validate_coord(st.get("x"), st.get("y"))
        elif op_n == "sleep":
            ms = st.get("ms")
            if not isinstance(ms, (int, float)) or ms < 0 or ms > 15_000:
                raise ValueError(f"steps[{idx}].ms must be in [0, 15000]")
        elif op_n == "type":
            txt = st.get("text", "")
            if not isinstance(txt, str) or len(txt.encode("utf-8")) > 4096:
                raise ValueError(f"steps[{idx}].text exceeds 4096 byte limit")
        elif op_n == "paste":
            txt = st.get("text", "")
            if not isinstance(txt, str) or len(txt.encode("utf-8")) > 65536:
                raise ValueError(f"steps[{idx}].text exceeds 65536 byte limit")
        if op_n not in SUPPORTED_OPS and op_n not in unsupported:
            unsupported.append(op_n)
        out.append(st)
    return out, unsupported


def _exec_win_move(x: int, y: int) -> None:
    if os.name != "nt":
        raise RuntimeError("Mouse move unsupported on non-Windows fallback")
    if not ctypes.windll.user32.SetCursorPos(int(x), int(y)):
        raise RuntimeError(f"Win32 SetCursorPos({x}, {y}) failed (UIPI or invalid desktop)")


def _exec_win_click(x: int, y: int, button: str = "left", count: int = 1) -> None:
    if os.name != "nt":
        raise RuntimeError("Mouse click unsupported on non-Windows fallback")
    user32 = ctypes.windll.user32
    _exec_win_move(x, y)
    down_flag, up_flag = (0x0008, 0x0010) if button == "right" else (0x0002, 0x0004)
    for _ in range(max(1, count)):
        user32.mouse_event(down_flag, 0, 0, 0, 0)
        user32.mouse_event(up_flag, 0, 0, 0, 0)


class FallbackState:
    def __init__(self, port: int, fps: int, ttl_secs: int = 28_800, max_session_secs: int = 7 * 86_400) -> None:
        self.port = port
        self.fps = max(2, min(30, fps))
        self.session_id = secrets.token_hex(16)
        env_adm = os.environ.get("MACHDIVE_ADMIN_TOKEN", "").strip()
        self.admin_token = env_adm if len(env_adm) >= 32 else secrets.token_hex(32)
        self.observer_token = secrets.token_hex(32)
        self.operator_token = secrets.token_hex(32)
        self.refresh_token = secrets.token_hex(32)
        self.ttl_secs = max(1, ttl_secs)
        self.max_session_secs = max(self.ttl_secs, max_session_secs)
        now = time.monotonic()
        self.expires_mono = now + self.ttl_secs
        self.max_expires_mono = now + self.max_session_secs
        self.revoked = False
        self.started_at = now
        self.paused = False
        self.hud_enabled = False
        self.blocklist = list(DEFAULT_PRIVACY_BLOCKLIST)
        self.seq = 0
        self.redacted_windows = 0
        self.capture_healthy = True
        self.capture_errors = 0
        self.last_capture_error: Optional[str] = None
        self.privacy_healthy = True
        self.privacy_errors = 0
        self.privacy_suppressed_frames = 0
        self.privacy_last_error: Optional[str] = None
        self.privacy_updated_mono = now
        self.lock = threading.Lock()
        self.last_jpeg: bytes = b""
        self.policy_epoch: int = 1
        self.last_jpeg_epoch: int = 0
        self.width = 1920
        self.height = 1080
        self.stop_event = threading.Event()
        self.approvals: Dict[str, Dict[str, Any]] = {}
        self.audit: List[Dict[str, Any]] = []
        self.audit_id = 0
        self.turns: List[Dict[str, Any]] = []
        self.turn_id = 0

    def record_audit(self, category: str, role: str, outcome: str, detail: str) -> None:
        with self.lock:
            self.audit_id += 1
            self.audit.append({
                "id": self.audit_id,
                "timestamp_ms": int(time.time() * 1000),
                "category": category,
                "role": role,
                "outcome": outcome,
                "detail": detail[:240],
                "persisted": False,
            })
            if len(self.audit) > 512:
                self.audit = self.audit[-512:]

    def session_payload(self) -> Dict[str, Any]:
        now = datetime.datetime.now(datetime.timezone.utc)
        expires = now + datetime.timedelta(seconds=max(0, self.expires_mono - time.monotonic()))
        max_exp = now + datetime.timedelta(seconds=max(0, self.max_expires_mono - time.monotonic()))
        from machdive.client import _query_process_start_time
        return {
            "pid": os.getpid(),
            "daemon_pid": os.getpid(),
            "daemon_start_time": _query_process_start_time(os.getpid()) or 0,
            "port": self.port,
            "session_id": self.session_id,
            "token": self.operator_token,
            "tokens": {
                "observer": self.observer_token,
                "operator": self.operator_token,
            },
            "refresh_token": self.refresh_token,
            "started_at": now.isoformat(),
            "expires_at": expires.isoformat(),
            "max_session_expires_at": max_exp.isoformat(),
            "ttl_seconds": self.ttl_secs,
            "privacy_mode": "blocklist",
            "backend": "python_fallback_experimental",
            "execution_mode": "experimental_restricted_fallback",
        }

    def authenticate(self, auth_header: Optional[str], required_role: str) -> Tuple[Optional[str], int]:
        if not auth_header or not auth_header.startswith("Bearer "):
            return None, 401
        now = time.monotonic()
        if self.revoked or now >= self.max_expires_mono:
            return None, 401
        presented = auth_header[7:]
        is_admin = hmac.compare_digest(presented, self.admin_token)
        is_op = hmac.compare_digest(presented, self.operator_token)
        is_obs = hmac.compare_digest(presented, self.observer_token)
        if is_admin:
            matched = "admin"
        elif is_op or is_obs:
            if now >= self.expires_mono:
                return None, 401
            matched = "operator" if is_op else "observer"
        else:
            return None, 401
        if ROLE_RANK[matched] < ROLE_RANK[required_role]:
            return None, 403
        return matched, 200

    def capture_loop(self) -> None:
        interval = 1.0 / self.fps
        while not self.stop_event.is_set():
            t0 = time.monotonic()
            if ImageGrab is None:
                with self.lock:
                    self.capture_healthy = False
                    self.last_capture_error = "Pillow ImageGrab unavailable"
            else:
                with self.lock:
                    epoch_before = self.policy_epoch
                    active_blocklist = list(self.blocklist)
                try:
                    rects = _win_privacy_rects(active_blocklist)
                except Exception as exc:
                    with self.lock:
                        self.privacy_healthy = False
                        self.privacy_errors += 1
                        self.privacy_suppressed_frames += 1
                        self.privacy_last_error = str(exc)
                        self.capture_healthy = False
                        self.last_jpeg = b""
                        self.last_jpeg_epoch = 0
                else:
                    try:
                        img = ImageGrab.grab().convert("RGB")
                        self.width, self.height = img.size
                        if rects and ImageDraw is not None:
                            draw = ImageDraw.Draw(img)
                            for rect in rects:
                                draw.rectangle(rect, fill=(12, 14, 18))
                        elif rects and ImageDraw is None:
                            raise RuntimeError("Pillow ImageDraw unavailable for privacy masking")
                        buf = io.BytesIO()
                        img.save(buf, format="JPEG", quality=78)
                        with self.lock:
                            if self.policy_epoch != epoch_before:
                                continue
                            self.seq += 1
                            self.redacted_windows = len(rects)
                            self.last_jpeg = buf.getvalue()
                            self.last_jpeg_epoch = epoch_before
                            self.capture_healthy = True
                            self.last_capture_error = None
                            self.privacy_healthy = True
                            self.privacy_last_error = None
                            self.privacy_updated_mono = time.monotonic()
                    except Exception as exc:
                        with self.lock:
                            self.capture_healthy = False
                            self.capture_errors += 1
                            self.last_capture_error = str(exc)
                            self.last_jpeg = b""
                            self.last_jpeg_epoch = 0
            dt = time.monotonic() - t0
            if dt < interval:
                time.sleep(interval - dt)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, default=17420)
    parser.add_argument("--fps", type=int, default=15)
    parser.add_argument("--token-ttl-secs", type=int, default=28_800)
    parser.add_argument("--max-session-secs", type=int, default=7 * 86_400)
    parser.add_argument("--strict-audit", action="store_true")
    parser.add_argument("--audit-log", type=str, default=None)
    parser.add_argument(
        "--i-understand-no-security-guarantees",
        action="store_true",
        help="Required acknowledgment that fallback_daemon.py is non-production with no security guarantees.",
    )
    args = parser.parse_args()

    if args.strict_audit:
        sys.stderr.write(
            "Error: Python fallback daemon cannot provide durable write-ahead --strict-audit guarantees. "
            "Use the native Rust machdive binary.\n"
        )
        sys.exit(2)

    if not args.i_understand_no_security_guarantees:
        sys.stderr.write(
            "ERROR: fallback_daemon.py is NON-PRODUCTION and provides NO MachDive security guarantees "
            "(no hardware hooks, no IPC identity verification, no integrity-level gate, no HUD physical approval). "
            "Use the native Rust `machdive` binary. To run for local development/testing only, pass "
            "--i-understand-no-security-guarantees.\n"
        )
        sys.exit(2)

    sys.stderr.write(
        "WARNING: Running NON-PRODUCTION MachDive fallback_daemon.py — NO SECURITY GUARANTEES.\n"
    )

    state = FallbackState(args.port, args.fps, args.token_ttl_secs, args.max_session_secs)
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
            parsed = urlparse(self.path)
            path = parsed.path
            qs = parse_qs(parsed.query)
            if path == "/health":
                self._send_json(200, {"ok": True})
                return
            if path == "/session/whoami":
                from machdive.client import _query_process_start_time
                self._send_json(200, {
                    "ok": True,
                    "session_id": state.session_id,
                    "daemon_pid": os.getpid(),
                    "daemon_start_time": _query_process_start_time(os.getpid()) or 0,
                })
                return
            required = "admin" if path == "/approval/pending" else (
                "operator" if path == "/approval/status" else "observer"
            )
            role, status = state.authenticate(self.headers.get("Authorization"), required)
            if status != 200 or role is None:
                self._send_json(status, {"ok": False, "error": "Unauthorized or forbidden"})
                return
            if path == "/status":
                with state.lock:
                    mask_age_ms = int((time.monotonic() - state.privacy_updated_mono) * 1000)
                    posture = "degraded" if (not state.privacy_healthy or not state.capture_healthy) else "restricted_experimental"
                    self._send_json(200, {
                        "ok": True,
                        "version": "3.2.5-py",
                        "execution_mode": "experimental_restricted_fallback",
                        "pid": os.getpid(),
                        "port": state.port,
                        "uptime_seconds": time.monotonic() - state.started_at,
                        "capture_backend": "python_fallback_experimental",
                        "supported_ops": sorted(SUPPORTED_OPS),
                        "screen_width": state.width,
                        "screen_height": state.height,
                        "ring_capacity": 1,
                        "ring_len": 1 if state.last_jpeg else 0,
                        "ring_memory_mb": round(len(state.last_jpeg) / (1024 * 1024), 3),
                        "target_fps": state.fps,
                        "actual_fps": float(state.fps) if state.capture_healthy else 0.0,
                        "capture_active": state.capture_healthy,
                        "capture_state": "active" if state.capture_healthy else "error",
                        "capture_healthy": state.capture_healthy,
                        "capture_errors": state.capture_errors,
                        "last_capture_error": state.last_capture_error,
                        "privacy_healthy": state.privacy_healthy,
                        "privacy_errors": state.privacy_errors,
                        "privacy_suppressed_frames": state.privacy_suppressed_frames,
                        "privacy_mask_age_ms": mask_age_ms,
                        "privacy_last_error": state.privacy_last_error,
                        "strict_audit": False,
                        "audit_wal_active": False,
                        "audit_degraded": False,
                        "unresolved_audit_transactions": [],
                        "token_expires_in_secs": max(0, int(state.expires_mono - time.monotonic())),
                        "auth_role": role,
                        "audit_events_count": len(state.audit),
                        "hud_enabled": state.hud_enabled,
                        "safety": {
                            "paused_by_human": False,
                            "manual_pause": state.paused,
                            "human_deadzone_px": 28,
                            "privacy_blocklist": state.blocklist,
                            "privacy_mode": "blocklist",
                            "privacy_allowlist": [],
                            "last_takeover_reason": None,
                            "emergency_stop_active": state.paused,
                            "launch_allowlist": [],
                            "hardware_hooks_active": False,
                            "hardware_hooks_degraded": True,
                            "workstation_locked": False,
                            "security_posture": posture,
                            "pending_approvals": sum(1 for v in state.approvals.values() if v["state"] == "pending"),
                        },
                    })
                return
            if path == "/windows":
                self._send_json(200, {"ok": True, "displays": [{"index": 0, "width": state.width, "height": state.height}], "windows": []})
                return
            if path == "/audit":
                since_id = int(qs.get("since_id", ["0"])[0])
                limit = max(1, min(512, int(qs.get("limit", ["50"])[0])))
                with state.lock:
                    entries = [e for e in state.audit if e["id"] > since_id][-limit:]
                    latest = state.audit_id
                self._send_json(200, {"ok": True, "latest_id": latest, "entries": entries})
                return
            if path == "/conversation":
                since_id = int(qs.get("since_id", ["0"])[0])
                with state.lock:
                    turns = [t for t in state.turns if t["id"] > since_id]
                self._send_json(200, {"ok": True, "turns": turns})
                return
            if path == "/voice/status":
                self._send_json(200, {
                    "ok": True,
                    "state": "idle",
                    "active_mode": "typed",
                    "turn_count": len(state.turns),
                    "barge_in_count": 0,
                    "active_subscribers": 0,
                })
                return
            if path == "/approval/pending":
                now = time.monotonic()
                pending = [
                    {
                        "request_id": k,
                        "steps_hash": v["steps_hash"],
                        "summary": v["summary"],
                        "reason": v["reason"],
                        "step_count": len(v["steps_preview"]),
                        "steps_preview": v["steps_preview"],
                        "state": v["state"],
                        "expires_in_secs": max(0, int(v["expires"] - now)),
                    }
                    for k, v in state.approvals.items()
                    if v["state"] == "pending" and v["expires"] > now
                ]
                self._send_json(200, {"ok": True, "pending": pending})
                return
            if path == "/approval/status":
                req_id = qs.get("request_id", [""])[0]
                rec = state.approvals.get(req_id)
                if not rec or rec["expires"] <= time.monotonic():
                    self._send_json(404, {"ok": False, "error": "Approval request not found or expired"})
                    return
                out: Dict[str, Any] = {
                    "request_id": req_id,
                    "state": rec["state"],
                    "expires_in_secs": max(0, int(rec["expires"] - time.monotonic())),
                }
                if rec["state"] == "approved":
                    out["approval_token"] = rec["token"]
                self._send_json(200, {"ok": True, "approval": out})
                return
            self._send_json(404, {"ok": False, "error": "Not found"})

        def do_POST(self) -> None:
            if not self._check_host_origin():
                self._send_json(403, {"ok": False, "error": "Forbidden host or origin"})
                return
            length = int(self.headers.get("Content-Length", "0"))
            if length > 256 * 1024:
                self._send_json(413, {"ok": False, "error": "Payload too large"})
                return
            try:
                body = json.loads(self.rfile.read(length).decode("utf-8")) if length else {}
            except Exception:
                self._send_json(400, {"ok": False, "error": "Invalid JSON body"})
                return
            path = urlparse(self.path).path

            if path == "/session/refresh":
                presented = str(body.get("refresh_token", ""))
                now = time.monotonic()
                if state.revoked or now >= state.max_expires_mono or not hmac.compare_digest(presented, state.refresh_token):
                    self._send_json(401, {"ok": False, "error": "Invalid or expired refresh_token"})
                    return
                state.observer_token = secrets.token_hex(32)
                state.operator_token = secrets.token_hex(32)
                state.refresh_token = secrets.token_hex(32)
                state.expires_mono = min(now + state.ttl_secs, state.max_expires_mono)
                _write_session_secure(state.session_payload())
                state.record_audit("session", "refresh", "renewed", "Non-admin tokens refreshed")
                self._send_json(200, {
                    "ok": True,
                    "refreshed": True,
                    "observer_token": state.observer_token,
                    "operator_token": state.operator_token,
                    "refresh_token": state.refresh_token,
                    "expires_in_secs": max(0, int(state.expires_mono - now)),
                })
                return

            required = (
                "admin"
                if path in ("/stop", "/session/rotate", "/session/revoke", "/approval/decide")
                else ("observer" if path in ("/observe", "/interact") else "operator")
            )
            role, status = state.authenticate(self.headers.get("Authorization"), required)
            if status != 200 or role is None:
                self._send_json(status, {"ok": False, "error": "Unauthorized or forbidden"})
                return

            if path == "/approval/request":
                steps = body.get("steps") or []
                if not isinstance(steps, list) or not steps or len(steps) > 64:
                    self._send_json(400, {"ok": False, "error": "steps must contain 1..=64 items"})
                    return
                req_id = secrets.token_hex(16)
                fp = _steps_fingerprint(steps)
                steps_preview = _preview_action_steps(steps)
                summary = "; ".join(p["summary"] for p in steps_preview)[:240]
                ttl = max(10, min(300, int(body.get("ttl_secs", 60))))
                rec = {
                    "steps_hash": fp,
                    "summary": summary,
                    "reason": str(body.get("reason", ""))[:512],
                    "steps_preview": steps_preview,
                    "state": "pending",
                    "expires": time.monotonic() + ttl,
                    "token": None,
                }
                state.approvals[req_id] = rec
                state.record_audit("approval", role, "requested", f"id={req_id} steps={len(steps_preview)}")
                self._send_json(200, {
                    "ok": True,
                    "approval": {
                        "request_id": req_id,
                        "steps_hash": fp,
                        "summary": rec["summary"],
                        "reason": rec["reason"],
                        "step_count": len(steps_preview),
                        "steps_preview": steps_preview,
                        "state": "pending",
                        "expires_in_secs": ttl,
                    },
                })
                return

            if path == "/approval/decide":
                req_id = str(body.get("request_id", ""))
                approve = bool(body.get("approve", False))
                rec = state.approvals.get(req_id)
                if not rec or rec["expires"] <= time.monotonic() or rec["state"] != "pending":
                    self._send_json(404, {"ok": False, "error": "Approval request not found or expired"})
                    return
                if approve:
                    if any(bool(p.get("details", {}).get("truncated", False)) for p in rec["steps_preview"]):
                        self._send_json(422, {"ok": False, "error": "Cannot approve an action batch with a truncated preview"})
                        return
                    rec["state"] = "approved"
                    rec["token"] = secrets.token_hex(32)
                    rec["expires"] = time.monotonic() + 60
                else:
                    rec["state"] = "denied"
                    rec["token"] = None
                state.record_audit("approval", "admin", rec["state"], f"id={req_id}")
                self._send_json(200, {"ok": True, "decision": {"request_id": req_id, "state": rec["state"], "approval_token": rec["token"]}})
                return

            if path == "/observe":
                with state.lock:
                    if not state.privacy_healthy:
                        self._send_json(503, {
                            "ok": False,
                            "error": f"Frame suppressed: privacy check failed closed ({state.privacy_last_error})",
                        })
                        return
                    if not state.capture_healthy or not state.last_jpeg or state.last_jpeg_epoch != state.policy_epoch:
                        self._send_json(503, {
                            "ok": False,
                            "error": state.last_capture_error or "No redacted frame available for active privacy policy",
                        })
                        return
                    age_s = time.monotonic() - state.privacy_updated_mono
                    if age_s > MAX_PRIVACY_MASK_AGE_SECS and os.name == "nt":
                        self._send_json(503, {
                            "ok": False,
                            "error": f"Frame suppressed: privacy mask cache stale ({int(age_s * 1000)} ms)",
                        })
                        return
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
                    "image_base64": base64.b64encode(jpg).decode("ascii"),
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
                        "backend": "python_fallback_experimental",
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

            if path == "/act":
                try:
                    steps, unsupported = _validate_batch_preflight(body.get("steps"))
                except ValueError as exc:
                    self._send_json(400, {"ok": False, "error": str(exc), "executed_steps": 0, "results": []})
                    return

                allow_destr = bool(body.get("allow_destructive", False))
                app_tok = body.get("approval_token")
                has_destr = _has_destructive_step(steps)
                authorized = (role == "admin" and allow_destr)
                matched_approval_id: Optional[str] = None
                if not authorized and app_tok:
                    fp = _steps_fingerprint(steps)
                    now = time.monotonic()
                    for k, v in state.approvals.items():
                        if v["state"] == "approved" and v["expires"] > now and v["token"] and hmac.compare_digest(str(app_tok), v["token"]):
                            if hmac.compare_digest(fp, v["steps_hash"]):
                                matched_approval_id = k
                                break
                    if not matched_approval_id:
                        state.record_audit("approval", role, "denied", "Invalid or mismatched approval_token")
                        self._send_json(403, {"ok": False, "error": "Invalid, expired, or mismatched approval_token", "executed_steps": 0, "results": []})
                        return
                    authorized = True

                if has_destr and not authorized:
                    state.record_audit("destructive", role, "blocked", "Operator self-approval rejected")
                    self._send_json(403, {"ok": False, "error": "Blocked destructive action: requires admin or single-use human approval_token", "executed_steps": 0, "results": []})
                    return

                # Reject unsupported ops BEFORE consuming approval_token or executing any step.
                if unsupported:
                    state.record_audit("destructive", role, "unsupported", f"ops={unsupported}")
                    self._send_json(501, {
                        "ok": False,
                        "error": f"Unsupported operation(s) in restricted Python fallback: {', '.join(unsupported)}",
                        "unsupported_ops": unsupported,
                        "executed_steps": 0,
                        "paused_by_human": False,
                        "results": [],
                    })
                    return

                if matched_approval_id is not None:
                    state.approvals[matched_approval_id]["state"] = "consumed"
                    state.approvals[matched_approval_id]["token"] = None
                    state.record_audit("approval", role, "consumed", f"id={matched_approval_id}")

                if state.paused:
                    self._send_json(200, {"ok": False, "executed_steps": 0, "total_duration_ms": 0.0, "paused_by_human": True, "blocked_reason": "Paused", "results": []})
                    return

                results: List[Dict[str, Any]] = []
                t_batch = time.monotonic()
                for idx, st in enumerate(steps):
                    t_step = time.monotonic()
                    op = str(st.get("op", "")).strip().lower()
                    try:
                        if op == "sleep":
                            time.sleep(float(st["ms"]) / 1000.0)
                        elif op == "move":
                            _exec_win_move(int(st["x"]), int(st["y"]))
                        elif op == "click":
                            _exec_win_click(int(st["x"]), int(st["y"]), button="left", count=1)
                        elif op == "rclick":
                            _exec_win_click(int(st["x"]), int(st["y"]), button="right", count=1)
                        elif op == "dblclick":
                            _exec_win_click(int(st["x"]), int(st["y"]), button="left", count=2)
                        results.append({
                            "index": idx,
                            "op": op,
                            "ok": True,
                            "duration_ms": (time.monotonic() - t_step) * 1000.0,
                            "detail": None,
                        })
                    except Exception as exc:
                        results.append({
                            "index": idx,
                            "op": op,
                            "ok": False,
                            "duration_ms": (time.monotonic() - t_step) * 1000.0,
                            "detail": str(exc),
                        })
                        self._send_json(200, {
                            "ok": False,
                            "executed_steps": idx + 1,
                            "total_duration_ms": (time.monotonic() - t_batch) * 1000.0,
                            "paused_by_human": False,
                            "blocked_reason": str(exc),
                            "results": results,
                        })
                        return

                self._send_json(200, {
                    "ok": True,
                    "executed_steps": len(results),
                    "total_duration_ms": (time.monotonic() - t_batch) * 1000.0,
                    "paused_by_human": False,
                    "results": results,
                })
                return

            if path == "/interact":
                text = str(body.get("text", "")).strip()
                mode = "voice" if body.get("mode") == "voice" else "typed"
                if not text:
                    self._send_json(400, {"ok": False, "error": "Interaction text cannot be empty"})
                    return
                with state.lock:
                    state.turn_id += 1
                    uid = state.turn_id
                    state.turns.append({"id": uid, "speaker": "user", "mode": mode, "text": text})
                    reply = "Fallback daemon supports status and pause only; use the native MachDive binary for full live voice and desktop control."
                    if text.lower() in ("stop", "pause", "freeze"):
                        state.paused = True
                        reply = "Emergency pause engaged."
                    elif text.lower() == "status":
                        reply = f"Restricted fallback online. Paused={state.paused}, privacy_healthy={state.privacy_healthy}."
                    state.turn_id += 1
                    aid = state.turn_id
                    state.turns.append({"id": aid, "speaker": "assistant", "mode": mode, "text": reply})
                self._send_json(200, {
                    "ok": True,
                    "mode": mode,
                    "intent": "fallback_restricted",
                    "reply_text": reply,
                    "speak": False,
                    "voice_state": "paused" if state.paused else "idle",
                    "requires_approval": False,
                    "user_turn_id": uid,
                    "assistant_turn_id": aid,
                })
                return

            if path == "/safety":
                action = body.get("action", "status")
                if action == "pause":
                    state.paused = True
                    state.record_audit("safety", role, "manual_pause", "Paused via fallback")
                elif action == "resume":
                    if role != "admin":
                        self._send_json(403, {"ok": False, "error": "Admin role required to resume"})
                        return
                    state.paused = False
                    state.record_audit("safety", role, "resumed", "Resumed via fallback admin")
                elif action == "add_blocklist":
                    with state.lock:
                        for kw in body.get("blocklist", []):
                            n = str(kw).strip().lower()
                            if n and n not in state.blocklist:
                                state.blocklist.append(n)
                        state.policy_epoch += 1
                        state.last_jpeg = b""
                        state.last_jpeg_epoch = 0
                    state.record_audit("safety", role, "add_blocklist", "Added blocklist keywords")
                elif action == "set_blocklist":
                    if role != "admin":
                        self._send_json(403, {"ok": False, "error": "Admin role required to replace blocklist"})
                        return
                    with state.lock:
                        state.blocklist = [str(kw).strip().lower() for kw in body.get("blocklist", []) if str(kw).strip()]
                        state.policy_epoch += 1
                        state.last_jpeg = b""
                        state.last_jpeg_epoch = 0
                    state.record_audit("safety", role, "set_blocklist", f"entries={len(state.blocklist)}")
                self._send_json(200, {"ok": True, "policy_epoch": state.policy_epoch, "safety": {"paused_by_human": False, "manual_pause": state.paused, "privacy_blocklist": state.blocklist}})
                return

            if path == "/session/rotate":
                state.observer_token = secrets.token_hex(32)
                state.operator_token = secrets.token_hex(32)
                state.admin_token = secrets.token_hex(32)
                state.refresh_token = secrets.token_hex(32)
                now = time.monotonic()
                state.expires_mono = now + state.ttl_secs
                state.max_expires_mono = now + state.max_session_secs
                _write_session_secure(state.session_payload())
                state.record_audit("session", "admin", "rotated", "All tokens rotated")
                self._send_json(200, {"ok": True, "rotated": True, "admin_token": state.admin_token, "ttl_seconds": state.ttl_secs})
                return

            if path == "/session/revoke":
                state.revoked = True
                with state.lock:
                    state.last_jpeg = b""
                    state.last_jpeg_epoch = 0
                try:
                    _session_path().unlink(missing_ok=True)
                except OSError:
                    pass
                state.record_audit("session", "admin", "revoked", "All tokens revoked")
                self._send_json(200, {"ok": True, "revoked": True})
                return

            if path == "/stop":
                state.record_audit("session", "admin", "stop", "Fallback shutdown requested")
                self._send_json(200, {"ok": True, "stopping": True})
                state.revoked = True
                state.stop_event.set()
                threading.Thread(target=server.shutdown, daemon=True).start()
                return

            self._send_json(404, {"ok": False, "error": "Not found"})

    _write_session_secure(state.session_payload())
    server = ThreadingHTTPServer(("127.0.0.1", args.port), Handler)
    try:
        server.serve_forever()
    finally:
        state.stop_event.set()
        server.server_close()


if __name__ == "__main__":
    main()
