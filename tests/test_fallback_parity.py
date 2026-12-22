"""Security parity tests for the pure-Python fallback daemon (runs headless on all OSes)."""

from __future__ import annotations

import http.client
import json
import os
import secrets
import subprocess
import sys
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "python"))

from machdive.client import session_file_path  # noqa: E402


class TestFallbackDaemonParity(unittest.TestCase):
    proc: subprocess.Popen[str]
    port: int
    admin_tok: str
    obs_tok: str
    op_tok: str
    ref_tok: str

    @classmethod
    def setUpClass(cls) -> None:
        cls.port = 17451
        cls.admin_tok = secrets.token_hex(32)
        env = os.environ.copy()
        env["MACHDIVE_ADMIN_TOKEN"] = cls.admin_tok
        env["PYTHONPATH"] = str(ROOT / "python")
        cls.proc = subprocess.Popen(
            [sys.executable, "-m", "machdive.fallback_daemon", "--port", str(cls.port), "--fps", "5", "--token-ttl-secs", "2"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            env=env,
            text=True,
        )
        sp = session_file_path()
        deadline = time.monotonic() + 8.0
        while time.monotonic() < deadline:
            if sp.is_file():
                try:
                    data = json.loads(sp.read_text(encoding="utf-8"))
                    if data.get("port") == cls.port and data.get("pid") == cls.proc.pid:
                        cls.obs_tok = data["tokens"]["observer"]
                        cls.op_tok = data["tokens"]["operator"]
                        cls.ref_tok = data["refresh_token"]
                        break
                except Exception:
                    pass
            time.sleep(0.05)
        else:
            cls.proc.terminate()
            raise RuntimeError("Fallback daemon did not become ready")

    @classmethod
    def tearDownClass(cls) -> None:
        if cls.proc.poll() is None:
            cls.proc.terminate()
            try:
                cls.proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                cls.proc.kill()

    def _req(self, method: str, path: str, headers: dict | None = None, body: dict | None = None) -> tuple[int, dict]:
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        raw = json.dumps(body).encode("utf-8") if body is not None else None
        hdrs = dict(headers or {})
        if raw is not None:
            hdrs.setdefault("Content-Type", "application/json")
        conn.request(method, path, body=raw, headers=hdrs)
        resp = conn.getresponse()
        data = json.loads(resp.read().decode("utf-8"))
        conn.close()
        return resp.status, data

    def test_01_no_admin_in_session_json(self) -> None:
        raw = session_file_path().read_text(encoding="utf-8")
        data = json.loads(raw)
        self.assertNotIn("admin", data.get("tokens", {}))
        self.assertNotIn(self.admin_tok, raw)
        self.assertIn("refresh_token", data)

    def test_02_minimal_health_endpoint(self) -> None:
        code, body = self._req("GET", "/health")
        self.assertEqual(code, 200)
        self.assertEqual(body, {"ok": True})

    def test_03_query_token_and_bad_host_origin_rejected(self) -> None:
        code, _ = self._req("GET", f"/status?token={self.obs_tok}")
        self.assertEqual(code, 401)
        code, _ = self._req("GET", "/status", {"Host": "evil.example:17451", "Authorization": f"Bearer {self.obs_tok}"})
        self.assertEqual(code, 403)
        code, _ = self._req("GET", "/status", {"Origin": "https://evil.example", "Authorization": f"Bearer {self.obs_tok}"})
        self.assertEqual(code, 403)

    def test_04_rbac_and_no_operator_self_approval(self) -> None:
        code, _ = self._req("POST", "/act", {"Authorization": f"Bearer {self.obs_tok}"}, {"steps": [{"op": "sleep", "ms": 1}]})
        self.assertEqual(code, 403)
        code, _ = self._req("POST", "/stop", {"Authorization": f"Bearer {self.op_tok}"}, {})
        self.assertEqual(code, 403)
        code, _ = self._req(
            "POST",
            "/act",
            {"Authorization": f"Bearer {self.op_tok}"},
            {"steps": [{"op": "close_window", "app": "Notepad"}], "allow_destructive": True},
        )
        self.assertEqual(code, 403)

    def test_05_out_of_band_approval_flow_and_replay_protection(self) -> None:
        steps = [{"op": "close_window", "app": "NonExistentWindow"}]
        code, req_res = self._req("POST", "/approval/request", {"Authorization": f"Bearer {self.op_tok}"}, {"steps": steps, "reason": "parity test"})
        self.assertEqual(code, 200)
        req_id = req_res["approval"]["request_id"]

        code, dec_res = self._req("POST", "/approval/decide", {"Authorization": f"Bearer {self.admin_tok}"}, {"request_id": req_id, "approve": True})
        self.assertEqual(code, 200)
        app_tok = dec_res["decision"]["approval_token"]
        self.assertTrue(app_tok)

        # Operator executes once with bound approval_token
        code, act_res = self._req("POST", "/act", {"Authorization": f"Bearer {self.op_tok}"}, {"steps": steps, "approval_token": app_tok})
        self.assertEqual(code, 200)
        self.assertTrue(act_res["ok"])

        # Replay rejected
        code, _ = self._req("POST", "/act", {"Authorization": f"Bearer {self.op_tok}"}, {"steps": steps, "approval_token": app_tok})
        self.assertEqual(code, 403)

    def test_06_refresh_recovers_after_short_ttl(self) -> None:
        time.sleep(2.3)
        code, _ = self._req("GET", "/status", {"Authorization": f"Bearer {self.op_tok}"})
        self.assertEqual(code, 401)
        code, ref_res = self._req("POST", "/session/refresh", {}, {"refresh_token": self.ref_tok})
        self.assertEqual(code, 200)
        self.assertNotIn("admin_token", ref_res)
        self.__class__.obs_tok = ref_res["observer_token"]
        self.__class__.op_tok = ref_res["operator_token"]
        self.__class__.ref_tok = ref_res["refresh_token"]
        new_op = ref_res["operator_token"]
        code, st = self._req("GET", "/status", {"Authorization": f"Bearer {new_op}"})
        self.assertEqual(code, 200)
        self.assertTrue(st["ok"])

    def test_07_long_paste_preview_untruncated(self) -> None:
        import hashlib

        payload = ("PARITY_LONG_TEXT_" * 250)[:4000]
        self.assertEqual(len(payload), 4000)
        steps = [{"op": "paste", "text": payload, "enter": False}]
        code, req_res = self._req(
            "POST",
            "/approval/request",
            {"Authorization": f"Bearer {self.op_tok}"},
            {"steps": steps, "reason": "long paste parity"},
        )
        self.assertEqual(code, 200)
        p0 = req_res["approval"]["steps_preview"][0]
        self.assertEqual(p0["details"]["text"], payload)
        self.assertEqual(p0["details"]["text_len"], 4000)
        self.assertEqual(p0["details"]["truncated"], False)
        self.assertEqual(p0["details"]["text_sha256"], hashlib.sha256(payload.encode("utf-8")).hexdigest())


if __name__ == "__main__":
    unittest.main()
