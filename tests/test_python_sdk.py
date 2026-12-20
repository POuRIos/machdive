"""End-to-end live integration tests for MachDive v2.1.0 HyperLive daemon, SDK, WS, and 10 MCP tools."""

from __future__ import annotations

import asyncio
import base64
import json
import subprocess
import sys
import tempfile
import unittest
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "python"))

from machdive import MachDiveClient, find_native_binary  # noqa: E402


class TestMachDiveLive(unittest.TestCase):
    admin: MachDiveClient
    client: MachDiveClient

    @classmethod
    def setUpClass(cls) -> None:
        cls.admin = MachDiveClient(port=17429, fps=60, role="admin")
        cls.admin.ensure_running()
        cls.client = MachDiveClient(port=17429, fps=60, role="operator", auto_start=False)

    @classmethod
    def tearDownClass(cls) -> None:
        try:
            cls.admin.stop()
        except Exception:
            pass

    def test_status_and_windows(self) -> None:
        st = self.client.status()
        self.assertTrue(st["ok"])
        self.assertEqual(st["version"], "2.1.0")
        self.assertGreater(st["screen_width"], 0)
        self.assertGreater(st["screen_height"], 0)
        self.assertGreaterEqual(st["ring_len"], 1)
        self.assertGreater(st["token_expires_in_secs"], 0)
        self.assertEqual(st["auth_role"], "operator")

        wins = self.client.windows()
        self.assertTrue(wins["ok"])
        self.assertGreaterEqual(len(wins["displays"]), 1)

    def test_observe_all_modes_including_delta_patch(self) -> None:
        for mode in ("foveal", "delta_patch", "filmstrip", "full", "annotated", "telemetry_only"):
            obs = self.client.observe(mode=mode, scale=0.45)
            self.assertTrue(obs["ok"], f"mode={mode} failed")
            self.assertIn("frame_age_ms", obs)
            self.assertIn("stale", obs)
            if mode == "telemetry_only":
                self.assertIsNone(obs["image_base64"])
            else:
                raw = base64.b64decode(obs["image_base64"])
                self.assertGreater(len(raw), 1000, f"mode={mode} image too small")

    def test_events_and_reflex(self) -> None:
        ev = self.client.events(since_id=0, limit=10)
        self.assertTrue(ev["ok"])
        self.assertIn("events", ev)

        ref = self.client.reflex(
            trigger={"kind": "settle", "quiet_ms": 0},
            then_steps=[{"op": "sleep", "ms": 1}],
            timeout_ms=1000,
        )
        self.assertTrue(ref["ok"])
        self.assertTrue(ref["triggered"])

    def test_ws_live_binary_video_stream_with_header_auth(self) -> None:
        import websockets

        url = self.client.ws_live_url(frames=True, fps=30, mode="stream")
        self.assertNotIn("token=", url)
        ws_headers = self.client.ws_auth_headers()

        async def grab_one() -> tuple[dict | None, bool]:
            tel = None
            got_bin = False
            async with websockets.connect(url, additional_headers=ws_headers, max_size=8 * 1024 * 1024) as ws:
                for _ in range(6):
                    msg = await asyncio.wait_for(ws.recv(), timeout=2.0)
                    if isinstance(msg, bytes):
                        got_bin = len(msg) > 500
                    else:
                        tel = json.loads(msg)
                    if tel is not None and got_bin:
                        break
            return tel, got_bin

        tel, got_bin = asyncio.run(grab_one())
        self.assertIsNotNone(tel, "Expected JSON telemetry over /ws/live")
        assert tel is not None
        self.assertIn("frame_age_ms", tel)
        self.assertIn("dropped_frames", tel)
        self.assertIn("capture_healthy", tel)
        self.assertTrue(got_bin, "Expected binary JPEG frame over /ws/live?frames=1")

    def test_watch_settle_and_safety_toggle(self) -> None:
        w = self.client.watch(event="settle", timeout_ms=2000, quiet_ms=60)
        self.assertTrue(w["ok"])
        self.assertTrue(w["matched"])

        p = self.client.safety("pause")
        self.assertTrue(p["safety"]["manual_pause"])
        blocked = self.client.act([{"op": "sleep", "ms": 10}], settle_after=False, return_observation=False)
        self.assertFalse(blocked["ok"])
        self.assertTrue(blocked["paused_by_human"])

        # Admin role is required to resume after pause
        r = self.admin.safety("resume")
        self.assertFalse(r["safety"]["manual_pause"])

    def test_clip_mp4_export(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            out_mp4 = str(Path(td) / "test_clip.mp4")
            res = self.client.clip(seconds=0.8, fps=15, out_path=out_mp4)
            self.assertTrue(res["ok"])
            self.assertTrue(Path(out_mp4).is_file())
            self.assertGreater(Path(out_mp4).stat().st_size, 1000)
            self.assertGreater(res.get("width", 0), 0)
            self.assertGreater(res.get("height", 0), 0)

    def test_http_mcp_endpoint_ten_tools(self) -> None:
        self.client.ensure_running()
        url = f"http://127.0.0.1:{self.client._port}/mcp"
        headers = {
            "Authorization": f"Bearer {self.client._token}",
            "Content-Type": "application/json",
        }
        payload = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}).encode("utf-8")
        req = urllib.request.Request(url, data=payload, headers=headers, method="POST")
        with urllib.request.urlopen(req, timeout=5) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        tools = data["result"]["tools"]
        self.assertEqual(len(tools), 10)

    def test_stdio_mcp_handshake_and_ten_tools(self) -> None:
        native = find_native_binary()
        cmd = [str(native), "mcp"] if native else [sys.executable, "-m", "machdive.mcp_server"]
        reqs = "\n".join([
            json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}),
            json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}),
            json.dumps({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "machdive_status", "arguments": {}}}),
        ]) + "\n"
        proc = subprocess.run(cmd, input=reqs, capture_output=True, text=True, timeout=15)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        lines = [json.loads(line) for line in proc.stdout.strip().splitlines() if line.strip()]
        self.assertEqual(len(lines), 3)
        self.assertEqual(lines[0]["result"]["serverInfo"]["name"], "machdive")
        self.assertEqual(lines[0]["result"]["serverInfo"]["version"], "2.1.0")
        self.assertEqual(len(lines[1]["result"]["tools"]), 10)


if __name__ == "__main__":
    unittest.main()
