"""End-to-end live integration tests for MachDive v3.2.3 Sentinel Velocity daemon, SDK, WS, voice, and 12 MCP tools."""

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
        if cls.admin._proc is not None and cls.admin._proc.poll() is None:
            cls.admin._proc.terminate()
            try:
                cls.admin._proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                cls.admin._proc.kill()

    def test_status_and_windows(self) -> None:
        st = self.client.status()
        self.assertTrue(st["ok"])
        self.assertEqual(st["version"], "3.2.3")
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
        self.assertEqual(len(tools), 12)
        self.assertNotIn("allow_destructive", json.dumps(tools))

    def test_stdio_mcp_handshake_and_eleven_tools(self) -> None:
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
        self.assertEqual(lines[0]["result"]["serverInfo"]["version"], "3.2.3")
        tools = lines[1]["result"]["tools"]
        self.assertEqual(len(tools), 12)
        self.assertNotIn("allow_destructive", json.dumps(tools))
        self.assertIn("machdive_audit", [t["name"] for t in tools])
        self.assertIn("machdive_interact", [t["name"] for t in tools])
        if native:
            st = json.loads(lines[2]["result"]["content"][0]["text"])
            self.assertFalse(st["capture_active"])
            self.assertEqual(st["capture_state"], "idle")
            self.assertEqual(st["ring_len"], 0)

    def test_stdio_mcp_lazy_capture_auto_idle_stop_and_rewake(self) -> None:
        import time

        native = find_native_binary()
        if not native:
            self.skipTest("Native binary required for lazy WGC auto-idle-stop test")

        proc = subprocess.Popen(
            [str(native), "mcp", "--fps", "60", "--role", "operator", "--idle-stop-secs", "2"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        assert proc.stdin is not None and proc.stdout is not None

        def rpc(obj: dict) -> dict:
            proc.stdin.write(json.dumps(obj) + "\n")
            proc.stdin.flush()
            line = proc.stdout.readline()
            self.assertTrue(line, "EOF from machdive mcp")
            return json.loads(line)

        try:
            # 1. Start idle: initialize + tools/list + status must NOT start WGC
            init = rpc({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
            self.assertEqual(init["result"]["serverInfo"]["name"], "machdive")
            st0 = json.loads(
                rpc({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "machdive_status", "arguments": {}}})["result"]["content"][0]["text"]
            )
            self.assertFalse(st0["capture_active"])
            self.assertEqual(st0["capture_state"], "idle")
            self.assertEqual(st0["ring_len"], 0)
            self.assertEqual(st0["idle_stop_secs"], 2)

            # 2. First observe wakes capture on demand
            obs1 = rpc({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "machdive_observe", "arguments": {"mode": "delta_patch"}},
            })
            self.assertNotIn("isError", obs1["result"])
            img1 = next(c for c in obs1["result"]["content"] if c["type"] == "image")
            self.assertGreater(len(base64.b64decode(img1["data"])), 500)

            st1 = json.loads(
                rpc({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "machdive_status", "arguments": {}}})["result"]["content"][0]["text"]
            )
            self.assertTrue(st1["capture_active"])
            self.assertEqual(st1["capture_state"], "active")
            self.assertGreaterEqual(st1["ring_len"], 1)

            # 3. Wait past idle-stop-secs -> capture stops and ring buffer is zeroized
            time.sleep(3.2)
            st2 = json.loads(
                rpc({"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "machdive_status", "arguments": {}}})["result"]["content"][0]["text"]
            )
            self.assertFalse(st2["capture_active"])
            self.assertEqual(st2["capture_state"], "idle")
            self.assertEqual(st2["ring_len"], 0)
            self.assertEqual(st2["ring_memory_mb"], 0.0)

            # 4. Second observe wakes capture again automatically on the same MCP process
            obs2 = rpc({
                "jsonrpc": "2.0",
                "id": 6,
                "method": "tools/call",
                "params": {"name": "machdive_observe", "arguments": {"mode": "delta_patch"}},
            })
            self.assertNotIn("isError", obs2["result"])
            img2 = next(c for c in obs2["result"]["content"] if c["type"] == "image")
            self.assertGreater(len(base64.b64decode(img2["data"])), 500)

            st3 = json.loads(
                rpc({"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "machdive_status", "arguments": {}}})["result"]["content"][0]["text"]
            )
            self.assertTrue(st3["capture_active"])
            self.assertEqual(st3["capture_state"], "active")
        finally:
            proc.stdin.close()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=3)


if __name__ == "__main__":
    unittest.main()
