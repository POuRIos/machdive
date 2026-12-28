"""Live security, privacy, RBAC, WAL strict-audit, voice, approval, hardware-hook, and reliability tests for MachDive v3.2.0."""

from __future__ import annotations

import asyncio
import concurrent.futures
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
from machdive.client import MachDiveError, find_native_binary, session_file_path  # noqa: E402


class TestMachDiveSecurityAndReliability(unittest.TestCase):
    admin: MachDiveClient
    op: MachDiveClient
    obs: MachDiveClient

    @classmethod
    def setUpClass(cls) -> None:
        cls.admin = MachDiveClient(port=17431, fps=60, role="admin", extra_args=["--no-physical-approval"])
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
        if cls.admin._proc is not None and cls.admin._proc.poll() is None:
            cls.admin._proc.terminate()
            try:
                cls.admin._proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                cls.admin._proc.kill()

    def _raw_http(self, method: str, path: str, headers: dict | None = None, body: str | None = None) -> tuple[int, str]:
        conn = http.client.HTTPConnection("127.0.0.1", self.admin._port, timeout=5)
        conn.request(method, path, body=body, headers=headers or {})
        resp = conn.getresponse()
        raw = resp.read().decode("utf-8", errors="replace")
        code = resp.status
        conn.close()
        return code, raw

    def test_01_session_file_excludes_admin_and_is_owner_only(self) -> None:
        sp = session_file_path()
        self.assertTrue(sp.is_file())
        raw_text = sp.read_text(encoding="utf-8")
        data = json.loads(raw_text)
        self.assertIn("tokens", data)
        self.assertIn("observer", data["tokens"])
        self.assertIn("operator", data["tokens"])
        self.assertNotIn("admin", data["tokens"])
        self.assertIn("refresh_token", data)
        self.assertNotIn(self.admin._token, raw_text)
        self.assertTrue(data.get("expires_at"))

        if os.name == "nt":
            who_out = subprocess.check_output(["whoami", "/user", "/fo", "csv", "/nh"], text=True)
            account, sid = [p.strip().strip('"') for p in who_out.strip().split(",", 1)]
            account_lc = account.lower()
            short_lc = account.rsplit("\\", 1)[-1].lower()
            sid_lc = sid.lower()

            acl_out = subprocess.check_output(["icacls", str(sp)], text=True)
            prefix = str(sp).lower()
            saw_owner = False
            for raw_line in acl_out.splitlines():
                line = raw_line.strip()
                if not line or line.lower().startswith("successfully processed"):
                    continue
                if line.lower().startswith(prefix):
                    line = line[len(prefix) :].strip()
                if not line or ":" not in line:
                    continue
                self.assertNotIn("(I)", line, f"Unexpected inherited ACE on session.json: {line}")
                principal = line.split(":", 1)[0].strip().lstrip("*").lower()
                for forbidden in ("everyone", "builtin\\users", "users", "authenticated users", "s-1-1-0", "s-1-5-32-545", "s-1-5-11"):
                    self.assertNotEqual(principal, forbidden, f"Forbidden broad ACL principal: {line}")
                if principal in (account_lc, sid_lc) or principal.endswith(f"\\{short_lc}"):
                    saw_owner = True
                else:
                    self.fail(f"Unexpected non-owner ACL principal on session.json: {line}")
            self.assertTrue(saw_owner, f"Expected owner ACE for {account} in icacls output:\n{acl_out}")

    def test_02_minimal_health_endpoint(self) -> None:
        code, raw = self._raw_http("GET", "/health")
        self.assertEqual(code, 200)
        self.assertEqual(json.loads(raw), {"ok": True})

    def test_03_query_string_token_is_rejected(self) -> None:
        tok = self.admin._token
        self.assertEqual(self._raw_http("GET", f"/status?token={tok}")[0], 401)
        self.assertEqual(self._raw_http("GET", f"/events?token={tok}")[0], 401)
        self.assertEqual(self._raw_http("GET", f"/stream/mjpeg?token={tok}")[0], 401)

    def test_04_single_use_ws_ticket_prevents_replay(self) -> None:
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

    def test_05_host_and_origin_validation_blocks_rebinding_and_csrf(self) -> None:
        tok = self.obs._token
        self.assertEqual(
            self._raw_http("GET", "/status", {"Host": "evil.example:17431", "Authorization": f"Bearer {tok}"})[0],
            403,
        )
        self.assertEqual(
            self._raw_http("GET", "/status", {"Origin": "https://evil.example", "Authorization": f"Bearer {tok}"})[0],
            403,
        )

    def test_06_rbac_boundaries_enforced(self) -> None:
        for path, body in (
            ("/act", {"steps": [{"op": "sleep", "ms": 1}]}),
            ("/clip", {"seconds": 0.5}),
            ("/stop", {}),
            ("/approval/pending", {}),
        ):
            method = "GET" if path == "/approval/pending" else "POST"
            code, _ = self._raw_http(
                method,
                path,
                {"Authorization": f"Bearer {self.obs._token}", "Content-Type": "application/json"},
                None if method == "GET" else json.dumps(body),
            )
            self.assertEqual(code, 403, f"Expected 403 for observer on {path}, got {code}")

        for path, body in (
            ("/stop", {}),
            ("/session/rotate", {}),
            ("/safety", {"action": "set_blocklist", "blocklist": [], "idempotency_key": "t06-idem-safety"}),
        ):
            code, _ = self._raw_http(
                "POST",
                path,
                {"Authorization": f"Bearer {self.op._token}", "Content-Type": "application/json"},
                json.dumps(body),
            )
            self.assertEqual(code, 403, f"Expected 403 for operator on {path}, got {code}")

    def test_07_operator_cannot_self_approve_destructive_and_oob_approval_works(self) -> None:
        # Operator self-approval with allow_destructive=True MUST fail with HTTP 403
        for i, steps in enumerate((
            [{"op": "launch", "command": "cmd /c calc"}],
            [{"op": "launch", "command": "python"}],
            [{"op": "close_window", "app": "Notepad"}],
            [{"op": "press", "combo": "f4+lalt"}],
            [{"op": "key_down", "key": "lalt"}, {"op": "press", "combo": "f4"}],
        )):
            import uuid as _uuid

            code, _ = self._raw_http(
                "POST",
                "/act",
                {"Authorization": f"Bearer {self.op._token}", "Content-Type": "application/json"},
                json.dumps({"steps": steps, "allow_destructive": True, "idempotency_key": f"t07-{i}-{_uuid.uuid4()}"}),
            )
            self.assertEqual(code, 403, f"Expected 403 for self-approved operator steps={steps}")

        # Out-of-band human approval workflow
        target_steps = [
            {"op": "press", "combo": "ctrl+s", "target_process": "notepad.exe"},
            {"op": "paste", "text": "approval preview payload", "enter": False, "target_process": "notepad.exe"},
            {"op": "close_window", "app": "NonExistentMachDiveWindow"},
        ]
        req_res = self.op.request_approval(target_steps, reason="security test")
        req_id = req_res["approval"]["request_id"]
        pending_list = self.admin.pending_approvals()["pending"]
        matched_pending = next((p for p in pending_list if p["request_id"] == req_id), None)
        self.assertIsNotNone(matched_pending, "Pending approval missing from /approval/pending")
        assert matched_pending is not None
        self.assertEqual(matched_pending["reason"], "security test")
        self.assertEqual(len(matched_pending["steps_hash"]), 64)
        self.assertEqual(matched_pending["step_count"], 3)
        previews = matched_pending["steps_preview"]
        self.assertEqual(previews[0]["details"]["combo"], "ctrl+s")
        self.assertEqual(previews[1]["details"]["text"], "approval preview payload")
        self.assertEqual(previews[2]["details"]["app"], "NonExistentMachDiveWindow")
        self.assertTrue(previews[2]["sensitive"])

        dec = self.admin.decide_approval(req_id, approve=True)
        app_tok = dec["decision"]["approval_token"]
        self.assertTrue(app_tok)

        # Mismatched steps rejected
        with self.assertRaises(MachDiveError):
            self.op.act([{"op": "close_window", "app": "OtherWindow"}], approval_token=app_tok)

        # Exact bound steps accepted once (even though window does not exist, validation passes)
        res = self.op.act(target_steps, approval_token=app_tok)
        self.assertIn("results", res)

        # Replay of single-use approval_token rejected
        with self.assertRaises(MachDiveError):
            self.op.act(target_steps, approval_token=app_tok)

    def test_08_reflex_hardening_and_audit_log(self) -> None:
        with self.assertRaises(MachDiveError):
            self.op.reflex(
                trigger={"kind": "settle", "quiet_ms": 0},
                then_steps=[{"op": "close_window", "app": "Notepad"}],
            )
        with self.assertRaises(MachDiveError):
            self.op.reflex(
                trigger={"kind": "settle", "quiet_ms": 0},
                then_steps=[{"op": "sleep", "ms": 1}],
                allow_destructive=True,
            )
        audit = self.obs.audit(since_id=0, limit=50)
        self.assertTrue(audit["ok"])
        self.assertGreaterEqual(len(audit["entries"]), 1)

    def test_09_hardware_hooks_ignore_synthetic_escape(self) -> None:
        st = self.op.status()
        if os.name == "nt":
            self.assertTrue(st["safety"]["hardware_hooks_active"], "Expected WH_KEYBOARD_LL/WH_MOUSE_LL hooks active")
        # Sending a synthetic Escape key must NOT trigger emergency stop when hardware hooks are active.
        wins = self.op.windows().get("windows", [])
        fg_proc = next(
            (w.get("process_name") for w in wins if w.get("is_foreground") and w.get("process_name")),
            "explorer.exe",
        )
        steps = [{"op": "press", "combo": "escape", "target_process": fg_proc}]
        req_res = self.op.request_approval(steps, reason="synthetic esc hook test")
        dec = self.admin.decide_approval(req_res["approval"]["request_id"], approve=True)
        app_tok = dec["decision"]["approval_token"]
        res = self.op.act(
            steps,
            approval_token=app_tok,
            settle_after=False,
            return_observation=False,
        )
        self.assertTrue(res["ok"])
        time.sleep(0.1)
        st_after = self.op.status()
        self.assertFalse(st_after["safety"]["emergency_stop_active"], "Synthetic ESC false-triggered emergency stop!")

    def test_10_clip_path_traversal_unc_ads_and_ext_rejected(self) -> None:
        for bad in ("../escape.mp4", "evil.exe", r"\\server\share\x.mp4", r"\\?\C:\temp\x.mp4", "clip.mp4:ads"):
            with self.assertRaises(MachDiveError, msg=f"Should reject clip path: {bad}"):
                self.op.clip(seconds=0.5, out_path=bad)

    def test_11_mid_batch_emergency_stop_requires_admin_resume(self) -> None:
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
        self.admin.safety("pause")
        t.join(timeout=2.0)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0

        self.assertIn("res", holder)
        self.assertFalse(holder["res"]["ok"])
        self.assertTrue(holder["res"]["paused_by_human"])
        self.assertLess(elapsed_ms, 500.0)

        with self.assertRaises(MachDiveError):
            self.op.safety("resume")
        res = self.admin.safety("resume")
        self.assertFalse(res["safety"]["manual_pause"])

    def test_12_privacy_metadata_redaction(self) -> None:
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
            time.sleep(0.15)
            red_wins = self.obs.windows()["windows"]
            matching = [w for w in red_wins if w["id"] == target["id"]]
            self.assertTrue(matching)
            self.assertEqual(matching[0]["title"], "[REDACTED]")
            self.assertEqual(matching[0]["process_name"], "[REDACTED]")

            redacted_count = 0
            deadline = time.monotonic() + 2.5
            while time.monotonic() < deadline:
                obs = self.obs.observe(mode="delta_patch", quality=82)
                redacted_count = obs.get("redacted_windows", 0)
                if redacted_count >= 1:
                    break
                time.sleep(0.1)
            self.assertGreaterEqual(redacted_count, 1)
        finally:
            self.admin.safety("set_blocklist", blocklist=orig)

    def test_13_token_rotation_keeps_admin_off_disk(self) -> None:
        old_obs = self.obs._token
        rot = self.admin.rotate_session()
        self.assertIn("admin_token", rot)
        raw_disk = session_file_path().read_text(encoding="utf-8")
        self.assertNotIn(rot["admin_token"], raw_disk)

        code, _ = self._raw_http("GET", "/status", {"Authorization": f"Bearer {old_obs}"})
        self.assertEqual(code, 401)
        self.obs._explicit_token = None
        self.op._explicit_token = None
        self.obs._load_session()
        self.op._load_session()
        self.assertTrue(self.obs.status()["ok"])

    def test_14_rate_limiter_returns_429_on_clip_burst(self) -> None:
        got_429 = False
        for idx in range(7):
            code, _ = self._raw_http(
                "POST",
                "/clip",
                {"Authorization": f"Bearer {self.op._token}", "Content-Type": "application/json"},
                json.dumps({"seconds": 0.2, "fps": 15, "out_path": "../reject.mp4", "idempotency_key": f"t14-clip-{idx}"}),
            )
            if code == 429:
                got_429 = True
                break
        self.assertTrue(got_429, "Expected HTTP 429 Too Many Requests from /clip rate limiter")

    def test_15_idle_concurrent_wake_and_active_reflex_lease(self) -> None:
        import secrets as _secrets

        native = find_native_binary()
        if not native:
            self.skipTest("Native binary required for idle wake test")
        adm_tok = _secrets.token_hex(32)
        env = os.environ.copy()
        env["MACHDIVE_ADMIN_TOKEN"] = adm_tok
        proc = subprocess.Popen(
            [str(native), "daemon", "--port", "17435", "--fps", "60", "--idle-stop-secs", "2"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            env=env,
        )
        sp = session_file_path()
        deadline = time.monotonic() + 8.0
        sess = None
        while time.monotonic() < deadline:
            if sp.is_file():
                try:
                    data = json.loads(sp.read_text(encoding="utf-8"))
                    if data.get("port") == 17435 and data.get("pid") == proc.pid:
                        sess = data
                        break
                except Exception:
                    pass
            time.sleep(0.05)
        self.assertIsNotNone(sess, "Idle daemon on 17435 did not start")
        assert sess is not None

        obs_tok = sess["tokens"]["observer"]
        op_tok = sess["tokens"]["operator"]
        idle_admin = MachDiveClient(port=17435, fps=60, role="admin", token=adm_tok, auto_start=False)
        idle_obs = MachDiveClient(port=17435, fps=60, role="observer", token=obs_tok, auto_start=False)
        idle_op = MachDiveClient(port=17435, fps=60, role="operator", token=op_tok, auto_start=False)
        try:
            st0 = idle_obs.status()
            self.assertFalse(st0["capture_active"])

            # Concurrent wake burst from idle
            def do_obs(_i: int) -> bool:
                c = MachDiveClient(port=17435, fps=60, role="observer", token=obs_tok, auto_start=False)
                return c.observe(mode="delta_patch")["ok"]

            with concurrent.futures.ThreadPoolExecutor(max_workers=3) as ex:
                results = list(ex.map(do_obs, range(3)))
            self.assertEqual(results, [True, True, True])

            # Reflex waiting longer than idle-stop-secs keeps CaptureLease active
            ref_res = idle_op.reflex(
                trigger={"kind": "window_appear", "process_name": "nonexistent_machdive_proc_xyz.exe"},
                then_steps=[{"op": "sleep", "ms": 1}],
                timeout_ms=2600,
            )
            self.assertTrue(ref_res["ok"])
            self.assertFalse(ref_res["triggered"])
            st_mid = idle_obs.status()
            self.assertTrue(st_mid["capture_active"], "Active reflex must hold CaptureLease past idle-stop-secs")
        finally:
            try:
                idle_admin.stop()
            except Exception:
                pass
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    proc.kill()

    def test_16_audit_sink_degraded_reporting(self) -> None:
        import secrets as _secrets
        import tempfile as _tempfile

        native = find_native_binary()
        if not native:
            self.skipTest("Native binary required for audit sink degraded test")

        with _tempfile.TemporaryDirectory() as td:
            blocker = Path(td) / "not_a_dir"
            blocker.write_text("blocker", encoding="utf-8")
            bad_sink = blocker / "audit.jsonl"

            adm_tok = _secrets.token_hex(32)
            env = os.environ.copy()
            env["MACHDIVE_ADMIN_TOKEN"] = adm_tok
            proc = subprocess.Popen(
                [
                    str(native),
                    "daemon",
                    "--port",
                    "17436",
                    "--fps",
                    "15",
                    "--idle-stop-secs",
                    "5",
                    "--audit-log",
                    str(bad_sink),
                ],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                env=env,
            )
            sp = session_file_path()
            deadline = time.monotonic() + 8.0
            sess = None
            while time.monotonic() < deadline:
                if sp.is_file():
                    try:
                        data = json.loads(sp.read_text(encoding="utf-8"))
                        if data.get("port") == 17436 and data.get("pid") == proc.pid:
                            sess = data
                            break
                    except Exception:
                        pass
                time.sleep(0.05)
            self.assertIsNotNone(sess, "Audit test daemon on 17436 did not start")
            assert sess is not None

            obs_client = MachDiveClient(
                port=17436, fps=15, role="observer", token=sess["tokens"]["observer"], auto_start=False
            )
            adm_client = MachDiveClient(
                port=17436, fps=15, role="admin", token=adm_tok, auto_start=False
            )
            try:
                st = obs_client.status()
                self.assertTrue(st["audit_degraded"])
                self.assertGreaterEqual(st["audit_write_errors"], 1)
                self.assertEqual(st["safety"]["security_posture"], "degraded")

                aud = obs_client.audit(since_id=0, limit=10)
                self.assertTrue(aud["audit_degraded"])
                self.assertTrue(aud["audit_sink"]["degraded"])
                self.assertGreaterEqual(aud["audit_write_errors"], 1)
            finally:
                try:
                    adm_client.stop()
                except Exception:
                    pass
                if proc.poll() is None:
                    proc.terminate()
                    try:
                        proc.wait(timeout=3)
                    except subprocess.TimeoutExpired:
                        proc.kill()

    def test_17_long_paste_approval_preview_is_untruncated(self) -> None:
        import hashlib as _hashlib

        payload = ("LONG_APPROVAL_PAYLOAD_0123456789_" * 155)[:5000]
        self.assertEqual(len(payload), 5000)
        steps = [
            {"op": "paste", "text": payload, "enter": False, "restore_clipboard": True},
            {"op": "close_window", "app": "NonExistentMachDiveWindow"},
        ]
        req_res = self.op.request_approval(steps, reason="untruncated preview test")
        req_id = req_res["approval"]["request_id"]
        pending_list = self.admin.pending_approvals()["pending"]
        item = next((p for p in pending_list if p["request_id"] == req_id), None)
        self.assertIsNotNone(item, "Long-paste approval request missing from /approval/pending")
        assert item is not None
        p0 = item["steps_preview"][0]
        self.assertEqual(p0["details"]["text"], payload)
        self.assertEqual(p0["details"]["text_len"], 5000)
        self.assertEqual(p0["details"]["truncated"], False)
        expected_sha = _hashlib.sha256(payload.encode("utf-8")).hexdigest()
        self.assertEqual(p0["details"]["text_sha256"], expected_sha)
        # Deny cleanly after verifying full preview
        dec = self.admin.decide_approval(req_id, approve=False)
        self.assertEqual(dec["decision"]["state"], "denied")

    def test_18_strict_audit_fail_closed_on_degraded_sink(self) -> None:
        import secrets as _secrets
        import tempfile as _tempfile

        native = find_native_binary()
        if not native:
            self.skipTest("Native binary required for strict-audit test")

        with _tempfile.TemporaryDirectory() as td:
            # 1) Unwritable sink MUST fail startup immediately under --strict-audit
            blocker = Path(td) / "not_a_dir"
            blocker.write_text("blocker", encoding="utf-8")
            bad_sink = blocker / "audit.jsonl"
            env = os.environ.copy()
            env["MACHDIVE_ADMIN_TOKEN"] = _secrets.token_hex(32)
            fail_proc = subprocess.run(
                [str(native), "daemon", "--port", "17438", "--fps", "15", "--audit-log", str(bad_sink), "--strict-audit", "--audit-ephemeral-key"],
                capture_output=True,
                text=True,
                env=env,
                timeout=5,
            )
            self.assertNotEqual(fail_proc.returncode, 0, "--strict-audit must fail startup on unwritable sink")

            # 1b) Pre-existing insecure audit.jsonl MUST fail startup closed under --strict-audit
            insecure_dir = Path(td) / "insecure_wal"
            insecure_dir.mkdir(parents=True, exist_ok=True)
            insecure_sink = insecure_dir / "audit.jsonl"
            insecure_sink.write_text("", encoding="utf-8")
            if os.name == "nt":
                subprocess.run(
                    ["icacls", str(insecure_sink), "/grant", "*S-1-5-32-545:(R)"],
                    capture_output=True,
                    check=True,
                )
            else:
                os.chmod(insecure_sink, 0o644)
            insecure_proc = subprocess.run(
                [str(native), "daemon", "--port", "17439", "--fps", "15", "--audit-log", str(insecure_sink), "--strict-audit", "--audit-ephemeral-key"],
                capture_output=True,
                text=True,
                env=env,
                timeout=5,
            )
            self.assertNotEqual(insecure_proc.returncode, 0, "--strict-audit must fail startup on insecure existing sink")

            # 2) Seed WAL via daemon #1 so MachDive itself creates & verifies owner-only ACLs,
            #    then append a simulated-crash INTENT line and verify daemon #2 recovers it.
            wal_dir = Path(td) / "wal_store"
            wal_path = wal_dir / "audit.jsonl"
            intent_line = json.dumps({
                "id": 1,
                "timestamp_ms": 1700000000000,
                "category": "session",
                "role": "admin",
                "outcome": "session_rotate",
                "detail": "simulated crash",
                "tx_id": "tx-crash-recovery-001",
                "tx_phase": "intent",
                "persisted": True,
            })

            def req_port(method: str, path: str, tok: str | None, body: dict | None = None) -> tuple[int, dict]:
                import uuid as _uuid

                conn = http.client.HTTPConnection("127.0.0.1", 17437, timeout=5)
                if body is not None and path in ("/safety", "/approval/decide", "/approval/request", "/act", "/clip", "/hud", "/interact"):
                    body = dict(body)
                    body.setdefault("idempotency_key", str(_uuid.uuid4()))
                raw = json.dumps(body).encode("utf-8") if body is not None else None
                hdrs: dict[str, str] = {}
                if tok:
                    hdrs["Authorization"] = f"Bearer {tok}"
                if raw is not None:
                    hdrs["Content-Type"] = "application/json"
                conn.request(method, path, body=raw, headers=hdrs)
                resp = conn.getresponse()
                data = json.loads(resp.read().decode("utf-8"))
                conn.close()
                return resp.status, data

            strict_key_prefix = Path(td) / "strict_audit_key"
            kg = subprocess.run(
                [str(native), "keygen", "--out", str(strict_key_prefix)],
                capture_output=True,
                text=True,
                env=env,
                timeout=10,
            )
            self.assertEqual(kg.returncode, 0, f"keygen failed: {kg.stderr}")

            def start_strict_daemon(adm_tok_val: str, label: str) -> tuple[subprocess.Popen[bytes], dict]:
                e = os.environ.copy()
                e["MACHDIVE_ADMIN_TOKEN"] = adm_tok_val
                p = subprocess.Popen(
                    [
                        str(native),
                        "daemon",
                        "--port",
                        "17437",
                        "--fps",
                        "15",
                        "--idle-stop-secs",
                        "5",
                        "--audit-log",
                        str(wal_path),
                        "--strict-audit",
                        "--audit-signing-key",
                        str(f"{strict_key_prefix}.key"),
                        "--no-physical-approval",
                    ],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    env=e,
                )
                sp_local = session_file_path()
                dl = time.monotonic() + 8.0
                s_data = None
                while time.monotonic() < dl:
                    if p.poll() is not None:
                        break
                    if sp_local.is_file():
                        try:
                            data = json.loads(sp_local.read_text(encoding="utf-8"))
                            if data.get("port") == 17437 and data.get("pid") == p.pid:
                                s_data = data
                                break
                        except Exception:
                            pass
                    time.sleep(0.05)
                if s_data is None:
                    rc = p.poll()
                    out_b = b""
                    err_b = b""
                    try:
                        out_b, err_b = p.communicate(timeout=2)
                    except subprocess.TimeoutExpired:
                        p.kill()
                        out_b, err_b = p.communicate(timeout=2)
                    self.fail(
                        f"Strict-audit test daemon ({label}) on 17437 did not start "
                        f"(rc={rc}, stderr={err_b.decode('utf-8', errors='replace').strip()!r}, "
                        f"stdout={out_b.decode('utf-8', errors='replace').strip()!r})"
                    )
                return p, s_data

            def close_proc_pipes(p: subprocess.Popen[bytes]) -> None:
                for stream in (p.stdout, p.stderr):
                    if stream is not None:
                        try:
                            stream.close()
                        except Exception:
                            pass

            # Daemon #1 creates wal_dir & wal_path with verified owner-only ACLs
            adm_tok_1 = _secrets.token_hex(32)
            proc1, _ = start_strict_daemon(adm_tok_1, "seed")
            try:
                code, _ = req_port("POST", "/stop", adm_tok_1, {})
                self.assertEqual(code, 200)
                proc1.wait(timeout=5)
            finally:
                if proc1.poll() is None:
                    proc1.terminate()
                    try:
                        proc1.wait(timeout=3)
                    except subprocess.TimeoutExpired:
                        proc1.kill()
                close_proc_pipes(proc1)

            # Append simulated crash INTENT line preserving existing NTFS DACL
            with wal_path.open("a", encoding="utf-8") as f:
                f.write(intent_line + "\n")

            # Daemon #2 recovers unresolved INTENT and runs full WAL strict-audit checks
            adm_tok = _secrets.token_hex(32)
            proc, sess = start_strict_daemon(adm_tok, "recovery")

            op_tok = sess["tokens"]["operator"]
            ref_tok = sess["refresh_token"]
            obs_client = MachDiveClient(
                port=17437, fps=15, role="observer", token=sess["tokens"]["observer"], auto_start=False
            )
            op_client = MachDiveClient(
                port=17437, fps=15, role="operator", token=op_tok, auto_start=False
            )

            try:
                st = obs_client.status()
                self.assertTrue(st["strict_audit"])
                self.assertTrue(st["audit_wal_active"])
                # v3.2.1 P0: recovered unresolved INTENT MUST immediately set audit_degraded=True
                self.assertTrue(st["audit_degraded"])
                self.assertTrue(
                    any(u["tx_id"] == "tx-crash-recovery-001" for u in st["unresolved_audit_transactions"]),
                    "Expected startup crash recovery to expose unresolved INTENT transaction",
                )

                # Sensitive operations (HTTP AND MCP) MUST be blocked until unresolved tx is reconciled!
                code, _ = req_port("POST", "/safety", adm_tok, {"action": "set_blocklist", "blocklist": ["1password"]})
                self.assertEqual(code, 503)
                code, mcp_res = req_port(
                    "POST",
                    "/mcp",
                    op_tok,
                    {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "machdive_safety", "arguments": {"action": "add_blocklist", "blocklist": ["secretapp"], "idempotency_key": "test-18-blocklist-1"}}},
                )
                self.assertEqual(code, 200)
                self.assertTrue(mcp_res["result"].get("isError"), "MCP add_blocklist must fail closed while WAL degraded")

                # Admin explicitly reconciles the recovered transaction -> WAL becomes healthy
                code, rec_res = req_port(
                    "POST",
                    "/audit/reconcile",
                    adm_tok,
                    {"tx_id": "tx-crash-recovery-001", "confirmed_outcome": "unknown_acknowledged", "note": "reviewed in test_18"},
                )
                self.assertEqual(code, 200)
                self.assertTrue(rec_res["ok"])
                self.assertFalse(obs_client.status()["audit_degraded"])

                # Healthy strict WAL write now succeeds & persists INTENT + COMMITTED
                code, _ = req_port("POST", "/safety", adm_tok, {"action": "set_blocklist", "blocklist": ["1password"]})
                self.assertEqual(code, 200)
                wal_lines = [json.loads(line) for line in wal_path.read_text(encoding="utf-8").splitlines() if line.strip()]
                self.assertTrue(any(e.get("tx_phase") == "reconciled" and e.get("tx_id") == "tx-crash-recovery-001" for e in wal_lines))
                self.assertTrue(any(e.get("outcome") == "set_blocklist" and e.get("tx_phase") == "intent" for e in wal_lines))
                self.assertTrue(any(e.get("outcome") == "set_blocklist:committed" and e.get("tx_phase") == "committed" for e in wal_lines))

                # Prepare a pending approval AND a pre-approved approval BEFORE tampering ACL
                req_res = op_client.request_approval(
                    [{"op": "close_window", "app": "NonExistent"}], reason="strict audit test"
                )
                req_id = req_res["approval"]["request_id"]
                pre_res = op_client.request_approval(
                    [{"op": "close_window", "app": "NonExistentPreApproved"}], reason="strict audit pre-approved"
                )
                pre_id = pre_res["approval"]["request_id"]
                code, pre_dec = req_port("POST", "/approval/decide", adm_tok, {"request_id": pre_id, "approve": True})
                self.assertEqual(code, 200)
                pre_tok = pre_dec["decision"]["approval_token"]

                # Tamper audit file ACL at runtime -> every sensitive operation MUST fail closed (503)
                if os.name == "nt":
                    subprocess.run(["icacls", str(wal_path), "/grant", "*S-1-5-32-545:(R)"], capture_output=True, check=True)
                else:
                    os.chmod(wal_path, 0o644)

                code, _ = req_port("POST", "/session/rotate", adm_tok, {})
                self.assertEqual(code, 503)

                code, _ = req_port("POST", "/session/refresh", None, {"refresh_token": ref_tok})
                self.assertEqual(code, 503)

                code, _ = req_port("POST", "/safety", adm_tok, {"action": "set_blocklist", "blocklist": []})
                self.assertEqual(code, 503)

                code, _ = req_port("POST", "/approval/decide", adm_tok, {"request_id": req_id, "approve": True})
                self.assertEqual(code, 503)

                # Pre-approved destructive /act MUST also fail closed (503) under tampered ACL
                code, _ = req_port(
                    "POST",
                    "/act",
                    op_tok,
                    {"steps": [{"op": "close_window", "app": "NonExistentPreApproved"}], "approval_token": pre_tok},
                )
                self.assertEqual(code, 503)

                # Verify failed rotate/refresh/set_blocklist left prior tokens & blocklist unchanged
                st_after = obs_client.status()
                self.assertIn("1password", st_after["safety"]["privacy_blocklist"])
                code, _ = req_port("GET", "/status", op_tok)
                self.assertEqual(code, 200)

                # Defensive actions (deny, pause, revoke, stop) MUST remain available!
                code, _ = req_port("POST", "/approval/decide", adm_tok, {"request_id": req_id, "approve": False})
                self.assertEqual(code, 200)

                code, _ = req_port("POST", "/safety", op_tok, {"action": "pause"})
                self.assertEqual(code, 200)

                code, _ = req_port("POST", "/safety", adm_tok, {"action": "resume"})
                self.assertEqual(code, 503)

                code, _ = req_port("POST", "/stop", adm_tok, {})
                self.assertEqual(code, 200)
            finally:
                for cli in (obs_client, op_client):
                    try:
                        cli._close_conn()
                    except Exception:
                        pass
                if proc.poll() is None:
                    proc.terminate()
                    try:
                        proc.wait(timeout=3)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                close_proc_pipes(proc)

    def test_19_voice_and_typed_unified_session_and_safety(self) -> None:
        r_typed = self.op.interact("status", mode="typed")
        self.assertTrue(r_typed["ok"])
        self.assertEqual(r_typed["mode"], "typed")
        self.assertEqual(r_typed["intent"], "report_status")

        # Voice destructive intent MUST route to out-of-band approval (never bypass!)
        r_destr = self.op.interact("close NonExistentMachDiveWindow", mode="voice")
        self.assertTrue(r_destr["ok"])
        self.assertEqual(r_destr["mode"], "voice")
        self.assertTrue(r_destr["requires_approval"])
        self.assertIsNotNone(r_destr["approval_request"])
        req_id = r_destr["approval_request"]["request_id"]

        # Voice self-approval attempt MUST be refused
        r_ref = self.op.interact(f"approve {req_id}", mode="voice")
        self.assertTrue(r_ref["ok"])
        self.assertEqual(r_ref["intent"], "refuse_self_approval")

        # Both typed and voice turns appear in the same conversation history
        conv = self.obs.conversation(since_id=0, limit=20)
        modes = {t["mode"] for t in conv["turns"]}
        self.assertIn("typed", modes)
        self.assertIn("voice", modes)

        # Clean up pending approval request
        self.admin.decide_approval(req_id, approve=False)

        # v3.2.1: Voice input-injecting commands (type/paste/press) MUST route to human approval
        r_type = self.op.interact("type supersecret123", mode="voice")
        self.assertTrue(r_type["ok"])
        self.assertTrue(r_type["requires_approval"])
        self.assertNotIn("supersecret123", json.dumps(r_type))
        self.admin.decide_approval(r_type["approval_request"]["request_id"], approve=False)

        # v3.2.1: Observer GET /conversation MUST NEVER see raw typed/pasted secrets
        conv_after = self.obs.conversation(since_id=0, limit=50)
        self.assertNotIn("supersecret123", json.dumps(conv_after))

        # v3.2.1: Bare "stop" in voice mode must NOT pause (prevents ambient-audio DoS)
        r_bare_stop = self.op.interact("stop", mode="voice")
        self.assertTrue(r_bare_stop["ok"])
        self.assertNotEqual(r_bare_stop["voice_state"], "paused")
        self.assertFalse(self.obs.status()["safety"]["manual_pause"])

        # Explicit multi-word emergency pause in voice mode engages pause immediately & admin resumes
        r_pause = self.op.interact("emergency stop", mode="voice")
        self.assertTrue(r_pause["ok"])
        self.assertEqual(r_pause["voice_state"], "paused")
        self.assertTrue(self.obs.status()["safety"]["manual_pause"])
        self.admin.safety("resume")

        # Live /ws/voice WebSocket with single-use /auth/ws-ticket
        import websockets

        tkt = self.op.create_ws_ticket()["ticket"]
        ws_url = f"ws://127.0.0.1:{self.op._port}/ws/voice?ticket={tkt}"

        async def _check_ws_voice() -> None:
            async def _wait_type(ws_conn: object, expected: str) -> dict:
                deadline = time.monotonic() + 3.0
                while time.monotonic() < deadline:
                    msg = json.loads(await asyncio.wait_for(ws_conn.recv(), timeout=3.0))
                    if msg.get("type") == expected:
                        return msg
                raise AssertionError(f"Did not receive {expected} on /ws/voice")

            async with websockets.connect(ws_url, max_size=4 * 1024 * 1024) as ws:
                hello = await _wait_type(ws, "voice_hello")
                self.assertEqual(hello.get("type"), "voice_hello")

                await ws.send(json.dumps({"type": "utterance", "text": "status", "mode": "voice"}))
                reply = await _wait_type(ws, "assistant_reply")
                self.assertEqual(reply["response"]["intent"], "report_status")

                await ws.send(json.dumps({"type": "interrupt"}))
                barge = await _wait_type(ws, "barge_in")
                self.assertEqual(barge.get("type"), "barge_in")

        asyncio.run(_check_ws_voice())

    def test_20_atomic_privacy_policy_transition_invalidates_frames(self) -> None:
        # Capture an initial frame so ring & caches are warm
        obs1 = self.obs.observe(mode="delta_patch")
        self.assertTrue(obs1["ok"])
        seq_before = obs1["frame_seq"]

        # Transition privacy policy via add_blocklist -> bumps policy_epoch and purges ring/cache immediately
        res_add = self.op.safety("add_blocklist", blocklist=["machdive_ephemeral_test_kw"])
        self.assertTrue(res_add["ok"])
        ep1 = res_add["policy_epoch"]
        self.assertGreaterEqual(ep1, 2)

        # Subsequent observation MUST be captured under the new policy epoch (newer seq than purged frame)
        deadline = time.monotonic() + 4.0
        obs2 = None
        while time.monotonic() < deadline:
            try:
                obs2 = self.obs.observe(mode="telemetry_only")
                if obs2.get("ok"):
                    break
            except Exception:
                pass
            time.sleep(0.05)
        self.assertIsNotNone(obs2, "Capture did not recover after atomic privacy policy transition")
        assert obs2 is not None
        self.assertGreater(obs2["frame_seq"], seq_before)

        # Switch privacy mode to allowlist and back via Admin
        res_mode = self.admin.safety("set_privacy_mode", privacy_mode="allowlist")
        self.assertTrue(res_mode["ok"])
        ep2 = res_mode["policy_epoch"]
        self.assertGreater(ep2, ep1)

        res_back = self.admin.safety("set_privacy_mode", privacy_mode="blocklist")
        self.assertTrue(res_back["ok"])
        self.assertGreater(res_back["policy_epoch"], ep2)


if __name__ == "__main__":
    unittest.main()
