"""End-to-end live integration tests for MachDive daemon, Python SDK, and MCP servers."""

from __future__ import annotations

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
    client: MachDiveClient

    @classmethod
    def setUpClass(cls) -> None:
        cls.client = MachDiveClient(port=17429, fps=30)
        cls.client.ensure_running()

    @classmethod
    def tearDownClass(cls) -> None:
        try:
            cls.client.stop()
        except Exception:
            pass

    def test_status_and_windows(self) -> None:
        st = self.client.status()
        self.assertTrue(st["ok"])
        self.assertGreater(st["screen_width"], 0)
        self.assertGreater(st["screen_height"], 0)
        self.assertGreaterEqual(st["ring_len"], 1)

        wins = self.client.windows()
        self.assertTrue(wins["ok"])
        self.assertGreaterEqual(len(wins["displays"]), 1)

    def test_observe_all_modes(self) -> None:
        for mode in ("foveal", "filmstrip", "full", "annotated", "telemetry_only"):
            obs = self.client.observe(mode=mode, scale=0.45)
            self.assertTrue(obs["ok"], f"mode={mode} failed")
            if mode == "telemetry_only":
                self.assertIsNone(obs["image_base64"])
            else:
                raw = base64.b64decode(obs["image_base64"])
                self.assertGreater(len(raw), 1024, f"mode={mode} image too small")

    def test_watch_settle_and_safety_toggle(self) -> None:
        w = self.client.watch(event="settle", timeout_ms=2000, quiet_ms=60)
        self.assertTrue(w["ok"])
        self.assertTrue(w["matched"])

        p = self.client.safety("pause")
        self.assertTrue(p["safety"]["manual_pause"])
        blocked = self.client.act([{"op": "sleep", "ms": 10}], settle_after=False, return_observation=False)
        self.assertFalse(blocked["ok"])
        self.assertTrue(blocked["paused_by_human"])

        r = self.client.safety("resume")
        self.assertFalse(r["safety"]["manual_pause"])

    def test_clip_mp4_export(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            out_mp4 = str(Path(td) / "test_clip.mp4")
            res = self.client.clip(seconds=0.8, fps=15, out_path=out_mp4)
            self.assertTrue(res["ok"])
            self.assertTrue(Path(out_mp4).is_file())
            self.assertGreater(Path(out_mp4).stat().st_size, 1000)

    def test_http_mcp_endpoint(self) -> None:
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
        self.assertEqual(len(tools), 8)

    def test_stdio_mcp_handshake_and_observe(self) -> None:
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
        self.assertEqual(len(lines[1]["result"]["tools"]), 8)


if __name__ == "__main__":
    unittest.main()
