"""Live security, privacy, RBAC, rate-limiting, and reliability tests for MachDive v2.1.0."""

from __future__ import annotations

import asyncio
import http.client
import json
import os
import subprocess
import sys
import threading
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "python"))

from machdive import MachDiveClient  # noqa: E402
from machdive.client import MachDiveError, session_file_path  # noqa: E402


class TestMachDiveSecurityAndReliability(unittest.TestCase):
    admin: MachDiveClient
    op: MachDiveClient
    obs: MachDiveClient

    @classmethod
    def setUpClass(cls) -> None:
        cls.admin = MachDiveClient(port=17431, fps=60, role="admin")
        cls.admin.ensure_running()
        cls.op = MachDiveClient(port=17431, fps=60, role="operator", auto_start=False)
        cls.obs = MachDiveClient(port=17431, fps=60, role="observer", auto_start=False)
        cls.op.ensure_running()
        cls.obs.ensure_running()

    @classmethod
    def tearDownClass(cls) -> None:
        try:
            cls.admin.stop()
        except Exception:
            pass

    def _raw_http(self, method: str, path: str, headers: dict | None = None, body: str | None = None) -> int:
        conn = http.client.HTTPConnection("127.0.0.1", self.admin._port, timeout=5)
        conn.request(method, path, body=body, headers=headers or {})
        resp = conn.getresponse()
        resp.read()
        code = resp.status
        conn.close()
        return code

    def test_01_session_file_schema_and_owner_only_acl(self) -> None:
        sp = session_file_path()
        self.assertTrue(sp.is_file())
        data = json.loads(sp.read_text(encoding="utf-8"))
        self.assertIn("tokens", data)
        for role in ("observer", "operator", "admin"):
            self.assertGreaterEqual(len(data["tokens"][role]), 32)
        self.assertTrue(data.get("expires_at"))

        if os.name == "nt":
            out = subprocess.check_output(
                ["powershell", "-NoProfile", "-Command", f"(Get-Acl '{sp}').Access.IdentityReference.Value"],
                text=True,
            )
            identities = [line.strip() for line in out.splitlines() if line.strip()]
            user = os.environ.get("USERNAME", "").lower()
            self.assertTrue(identities, "Expected ACL entries")
            for ident in identities:
                self.assertIn(user, ident.lower(), f"Unexpected non-owner ACL entry: {ident}")

    def test_02_query_string_token_is_rejected(self) -> None:
        tok = self.admin._token
        self.assertEqual(self._raw_http("GET", f"/status?token={tok}"), 401)
        self.assertEqual(self._raw_http("GET", f"/events?token={tok}"), 401)
        self.assertEqual(self._raw_http("GET", f"/stream/mjpeg?token={tok}"), 401)

    def test_03_single_use_ws_ticket_prevents_replay(self) -> None:
        import websockets

        tkt = self.obs.create_ws_ticket()["ticket"]
        ws_url = f"ws://127.0.0.1:{self.admin._port}/ws/live?frames=0&ticket={tkt}"

        async def connect_once() -> None:
            async with websockets.connect(ws_url, max_size=4 * 1024 * 1024) as ws:
                msg = await asyncio.wait_for(ws.recv(), timeout=2.0)
                self.assertIn("telemetry", msg)

        asyncio.run(connect_once())

        with self.assertRaises(Exception):
            asyncio.run(connect_once())

    def test_04_host_and_origin_validation_blocks_rebinding_and_csurf(self) -> None:
        tok = self.obs._token
        # Bad Host header
        self.assertEqual(
            self._raw_http("GET", "/status", {"Host": "evil.example:17431", "Authorization": f"Bearer {tok}"}),
            403,
        )
        # Cross-site Origin header
        self.assertEqual(
            self._raw_http("GET", "/status", {"Origin": "https://evil.example", "Authorization": f"Bearer {tok}"}),
            403,
        )

    def test_05_rbac_boundaries_enforced(self) -> None:
        # Observer cannot act, reflex, clip, or stop
        for path, body in (
            ("/act", {"steps": [{"op": "sleep", "ms": 1}]}),
            ("/clip", {"seconds": 0.5}),
            ("/stop", {}),
        ):
            code = self._raw_http(
                "POST",
                path,
                {"Authorization": f"Bearer {self.obs._token}", "Content-Type": "application/json"},
                json.dumps(body),
            )
            self.assertEqual(code, 403, f"Expected 403 for observer on {path}, got {code}")

        # Operator cannot stop, rotate, or wipe blocklist
        for path, body in (
            ("/stop", {}),
            ("/session/rotate", {}),
            ("/safety", {"action": "set_blocklist", "blocklist": []}),
        ):
            code = self._raw_http(
                "POST",
                path,
                {"Authorization": f"Bearer {self.op._token}", "Content-Type": "application/json"},
                json.dumps(body),
            )
            self.assertEqual(code, 403, f"Expected 403 for operator on {path}, got {code}")

    def test_06_reflexbus_launch_close_and_destructive_combo_gates(self) -> None:
        # Launch shell blocked
        with self.assertRaises(MachDiveError):
            self.op.act([{"op": "launch", "command": "cmd.exe"}], allow_destructive=True)
        # CloseWindow blocked without allow_destructive
        with self.assertRaises(MachDiveError):
            self.op.act([{"op": "close_window", "app": "Notepad"}], allow_destructive=False)
        # Canonical reversed destructive combo blocked
        with self.assertRaises(MachDiveError):
            self.op.act([{"op": "press", "combo": "f4+lalt"}], allow_destructive=False)
        # Multi-step held-key bypass blocked
        with self.assertRaises(MachDiveError):
            self.op.act(
                [{"op": "key_down", "key": "lalt"}, {"op": "press", "combo": "f4"}],
                allow_destructive=False,
            )

    def test_07_clip_path_traversal_and_extension_rejected(self) -> None:
        with self.assertRaises(MachDiveError):
            self.op.clip(seconds=0.5, out_path="../escape.mp4")
        with self.assertRaises(MachDiveError):
            self.op.clip(seconds=0.5, out_path="evil.exe")

    def test_08_mid_batch_emergency_stop_requires_admin_resume(self) -> None:
        holder: dict = {}

        def run_batch() -> None:
            holder["res"] = self.op.act(
                [{"op": "sleep", "ms": 2000}],
                settle_after=False,
                return_observation=False,
            )

        t = threading.Thread(target=run_batch, daemon=True)
        t.start()
        time.sleep(0.12)
        t0 = time.perf_counter()
        # Use a separate client so we don't wait on self.op._lock while op.act() is sleeping.
        self.admin.safety("pause")
        t.join(timeout=2.0)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0

        self.assertIn("res", holder)
        self.assertFalse(holder["res"]["ok"])
        self.assertTrue(holder["res"]["paused_by_human"])
        self.assertLess(elapsed_ms, 500.0, f"Emergency stop took too long: {elapsed_ms:.1f} ms")

        # Operator cannot resume after pause
        with self.assertRaises(MachDiveError):
            self.op.safety("resume")
        # Admin can resume cleanly
        res = self.admin.safety("resume")
        self.assertFalse(res["safety"]["manual_pause"])

    def test_09_privacy_metadata_redaction(self) -> None:
        wins = self.obs.windows().get("windows", [])
        if not wins:
            self.skipTest("No visible windows to test metadata redaction")
        target = next((w for w in wins if not w.get("is_minimized") and len(w.get("title", "")) >= 4), None)
        if not target:
            self.skipTest("No non-minimized titled window available")

        keyword = target["title"].split()[0][:12].lower()
        orig = self.admin.safety("status")["safety"]["privacy_blocklist"]
        try:
            self.op.safety("add_blocklist", blocklist=[keyword])
            time.sleep(0.2)
            red_wins = self.obs.windows()["windows"]
            matching = [w for w in red_wins if w["id"] == target["id"]]
            self.assertTrue(matching)
            self.assertEqual(matching[0]["title"], "[REDACTED]")
            self.assertEqual(matching[0]["process_name"], "[REDACTED]")

            obs = self.obs.observe(mode="delta_patch")
            self.assertGreaterEqual(obs["redacted_windows"], 1)
        finally:
            self.admin.safety("set_blocklist", blocklist=orig)

    def test_10_token_rotation_invalidates_old_tokens(self) -> None:
        old_obs = self.obs._token
        self.admin.rotate_session()
        code = self._raw_http("GET", "/status", {"Authorization": f"Bearer {old_obs}"})
        self.assertEqual(code, 401)
        # Refresh client tokens from updated session.json
        self.obs._explicit_token = None
        self.op._explicit_token = None
        self.obs._load_session()
        self.op._load_session()
        self.assertTrue(self.obs.status()["ok"])

    def test_11_rate_limiter_returns_429_on_clip_burst(self) -> None:
        # /clip allows burst=4; issuing 6 rapid requests should hit HTTP 429
        got_429 = False
        for _ in range(7):
            code = self._raw_http(
                "POST",
                "/clip",
                {"Authorization": f"Bearer {self.op._token}", "Content-Type": "application/json"},
                json.dumps({"seconds": 0.2, "fps": 15, "out_path": "../reject.mp4"}),
            )
            if code == 429:
                got_429 = True
                break
        self.assertTrue(got_429, "Expected HTTP 429 Too Many Requests from /clip rate limiter")


if __name__ == "__main__":
    unittest.main()
