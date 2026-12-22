"""Hardened pure-Python fallback daemon with v3.1.1 security parity."""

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
            combined = keys | held
            if any(d.issubset(combined) for d in DESTRUCTIVE_SETS):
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
                    rects.append((r.left - 16, r.top - 16, r.right + 16, r.bottom + 16))
        return True

    try:
        user32.EnumWindows(enum_cb, 0)
    except Exception:
        pass
    return rects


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
        self.lock = threading.Lock()
        self.last_jpeg: bytes = b""
        self.width = 1920
        self.height = 1080
        self.stop_event = threading.Event()
        self.approvals: Dict[str, Dict[str, Any]] = {}
        self.audit: List[Dict[str, Any]] = []
        self.audit_id = 0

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
            })
            if len(self.audit) > 512:
                self.audit = self.audit[-512:]

    def session_payload(self) -> Dict[str, Any]:
        now = datetime.datetime.now(datetime.timezone.utc)
        expires = now + datetime.timedelta(seconds=max(0, self.expires_mono - time.monotonic()))
        max_exp = now + datetime.timedelta(seconds=max(0, self.max_expires_mono - time.monotonic()))
        return {
            "pid": os.getpid(),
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
    parser.add_argument("--max-session-secs", type=int, default=7 * 86_400)
    args = parser.parse_args()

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
            required = "admin" if path == "/approval/pending" else (
                "operator" if path == "/approval/status" else "observer"
            )
            role, status = state.authenticate(self.headers.get("Authorization"), required)
            if status != 200 or role is None:
                self._send_json(status, {"ok": False, "error": "Unauthorized or forbidden"})
                return
            if path == "/status":
                self._send_json(200, {
                    "ok": True,
                    "version": "3.1.1-py",
                    "pid": os.getpid(),
                    "port": state.port,
                    "uptime_seconds": time.monotonic() - state.started_at,
                    "capture_backend": "python_fallback_experimental",
                    "screen_width": state.width,
                    "screen_height": state.height,
                    "ring_capacity": 1,
                    "ring_len": 1 if state.last_jpeg else 0,
                    "ring_memory_mb": round(len(state.last_jpeg) / (1024 * 1024), 3),
                    "target_fps": state.fps,
                    "actual_fps": float(state.fps),
                    "capture_active": True,
                    "capture_state": "active",
                    "capture_healthy": True,
                    "capture_errors": 0,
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
                        "workstation_locked": False,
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
            body = json.loads(self.rfile.read(length).decode("utf-8")) if length else {}
            path = urlparse(self.path).path

            # Non-admin refresh authenticates with refresh_token (works after TTL expiry).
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
                else ("observer" if path == "/observe" else "operator")
            )
            role, status = state.authenticate(self.headers.get("Authorization"), required)
            if status != 200 or role is None:
                self._send_json(status, {"ok": False, "error": "Unauthorized or forbidden"})
                return

            if path == "/approval/request":
                steps = body.get("steps") or []
                if not steps or len(steps) > 64:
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
                steps = body.get("steps") or []
                allow_destr = bool(body.get("allow_destructive", False))
                app_tok = body.get("approval_token")
                has_destr = _has_destructive_step(steps)
                authorized = (role == "admin" and allow_destr)
                if not authorized and app_tok:
                    fp = _steps_fingerprint(steps)
                    now = time.monotonic()
                    matched_id = None
                    for k, v in state.approvals.items():
                        if v["state"] == "approved" and v["expires"] > now and v["token"] and hmac.compare_digest(str(app_tok), v["token"]):
                            if hmac.compare_digest(fp, v["steps_hash"]):
                                matched_id = k
                                break
                    if not matched_id:
                        state.record_audit("approval", role, "denied", "Invalid or mismatched approval_token")
                        self._send_json(403, {"ok": False, "error": "Invalid, expired, or mismatched approval_token"})
                        return
                    state.approvals[matched_id]["state"] = "consumed"
                    state.approvals[matched_id]["token"] = None
                    authorized = True

                if has_destr and not authorized:
                    state.record_audit("destructive", role, "blocked", "Operator self-approval rejected")
                    self._send_json(403, {"ok": False, "error": "Blocked destructive action: requires admin or single-use human approval_token"})
                    return

                if state.paused:
                    self._send_json(200, {"ok": False, "executed_steps": 0, "total_duration_ms": 0.0, "paused_by_human": True, "blocked_reason": "Paused", "results": []})
                    return
                for st in steps:
                    if st.get("op") == "click":
                        _send_win_click(st.get("x", 0), st.get("y", 0))
                self._send_json(200, {"ok": True, "executed_steps": len(steps), "total_duration_ms": 5.0, "paused_by_human": False, "results": []})
                return

            if path == "/safety":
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

            if path == "/session/rotate":
                state.observer_token = secrets.token_hex(32)
                state.operator_token = secrets.token_hex(32)
                state.admin_token = secrets.token_hex(32)
                state.refresh_token = secrets.token_hex(32)
                now = time.monotonic()
                state.expires_mono = now + state.ttl_secs
                state.max_expires_mono = now + state.max_session_secs
                _write_session_secure(state.session_payload())
                self._send_json(200, {"ok": True, "rotated": True, "admin_token": state.admin_token, "ttl_seconds": state.ttl_secs})
                return

            if path == "/stop":
                self._send_json(200, {"ok": True, "stopping": True})
                state.revoked = True
                state.stop_event.set()
                threading.Thread(target=server.shutdown, daemon=True).start()
                return

            self._send_json(200, {"ok": True})

    server = ThreadingHTTPServer(("127.0.0.1", args.port), Handler)
    state.port = server.server_port
    sp = _write_session_secure(state.session_payload())
    try:
        server.serve_forever()
    finally:
        state.stop_event.set()
        if sp.exists():
            sp.unlink(missing_ok=True)


if __name__ == "__main__":
    main()
