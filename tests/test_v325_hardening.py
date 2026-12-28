"""Comprehensive regression & hardening test suite for MachDive v3.2.5 ("Sentinel Velocity").

Covers:
1. No silent `except TypeError:` retry in sync or async tool dispatch paths.
2. Bridge WebSocket URL validation (strict wss://, host allowlist, no ?key=/token=, no userinfo,
   CRLF/fragment rejection, loopback opt-in).
3. Gemini Live GA default (`models/gemini-live-1`), real `setup` -> `setupComplete` handshake gating
   (zero goal/audio/video sent prior to `setupComplete`), pre-handshake close/error handling, `goAway`,
   and explicit model override compatibility.
4. P0 `target_app` / `target_process` schema support on `type`/`paste` steps and live daemon rejection
   of mismatched `target_process`.
5. Hybrid `SHA-256 + Ed25519` CLI (`keygen`, `sign-file`, `verify-sig`, `verify-audit`), live daemon
   `--approval-pubkey` (403 unsigned) and `--require-physical-approval` (428 without physical hotkey),
   and WAL hash-chain tamper detection.
6. Static regression test confirming ZERO `Command::new("icacls")` or `Command::new("whoami")` under `crates/`.
7. Separated benchmark metrics (`H_observe_throughput_per_sec` vs `H_real_agent_cycle_ms`) in `verify_perf_gate.py`.
"""

from __future__ import annotations

import asyncio
import copy
import json
import os
import re
import secrets
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Dict, List

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "python"))
sys.path.insert(0, str(ROOT / "bridges"))
sys.path.insert(0, str(ROOT / "scripts"))

from machdive import MachDiveClient, find_native_binary  # noqa: E402
import provider_common  # noqa: E402
from provider_common import (  # noqa: E402
    AsyncQueueAudioIO,
    AsyncToolDispatcher,
    BridgeHealth,
    FakeAudioOutSink,
    dispatch_validated_tool_call,
    validate_bridge_ws_url,
    validate_tool_arguments,
)
from openai_realtime_bridge import OpenAIRealtimeBridge  # noqa: E402
from gemini_live_bridge import DEFAULT_GEMINI_LIVE_MODEL, GeminiLiveBridge  # noqa: E402
from verify_perf_gate import evaluate_perf_gate  # noqa: E402


class _RaisingTypeErrorClient:
    """Accepts idempotency kwargs cleanly, then raises TypeError internally."""

    def __init__(self) -> None:
        self.calls = 0

    def voice_tool_call(
        self,
        name: str,
        arguments: Dict[str, Any],
        call_id: str | None = None,
        idempotency_key: str | None = None,
    ) -> Dict[str, Any]:
        self.calls += 1
        raise TypeError("internal bug inside voice_tool_call")

    def report_voice_health(self, snap: Dict[str, Any]) -> Dict[str, Any]:
        return {"ok": True}

    def save_voice_turn(self, **kwargs: Any) -> Dict[str, Any]:
        return {"ok": True}


class _LegacySyncClient:
    """Legacy client accepting only (name, arguments) — dispatched ONCE without TypeError retry."""

    def __init__(self) -> None:
        self.calls = 0

    def voice_tool_call(self, name: str, arguments: Dict[str, Any]) -> Dict[str, Any]:
        self.calls += 1
        return {"ok": True, "name": name, "args": arguments}


def _http_json(
    url: str,
    method: str = "GET",
    token: str | None = None,
    body: Dict[str, Any] | None = None,
) -> tuple[int, Dict[str, Any]]:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    headers: Dict[str, str] = {}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    if data is not None:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=5.0) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        try:
            parsed = json.loads(raw)
        except Exception:
            parsed = {"raw": raw}
        return exc.code, parsed


class TestV325Hardening(unittest.TestCase):
    def test_no_type_error_silent_retry_sync_and_async(self) -> None:
        # Sync path executes strictly once on internal TypeError
        c_sync = _RaisingTypeErrorClient()
        res = dispatch_validated_tool_call(c_sync, "machdive_status", {}, call_id="cid_1")  # type: ignore[arg-type]
        self.assertFalse(res["ok"])
        self.assertEqual(res.get("error_class"), "TypeError")
        self.assertEqual(c_sync.calls, 1)

        # Legacy 2-arg client succeeds on single invocation via upfront signature inspection
        c_legacy = _LegacySyncClient()
        res_leg = dispatch_validated_tool_call(c_legacy, "machdive_status", {}, call_id="cid_2")  # type: ignore[arg-type]
        self.assertTrue(res_leg["ok"])
        self.assertEqual(c_legacy.calls, 1)

        # Async path executes strictly once on internal TypeError (no retry!)
        async def _run_async() -> None:
            c_async = _RaisingTypeErrorClient()
            health = BridgeHealth("test")
            disp = AsyncToolDispatcher(c_async, health, max_retries=2)
            out = await disp.dispatch("machdive_status", {}, call_id="cid_async_1")
            await disp.close()
            self.assertFalse(out["ok"])
            self.assertEqual(out.get("error_class"), "TypeError")
            self.assertEqual(c_async.calls, 1)

        asyncio.run(_run_async())

    def test_bridge_ws_url_validation(self) -> None:
        # Valid official endpoints
        self.assertTrue(
            validate_bridge_ws_url(
                "wss://api.openai.com/v1/realtime?model=gpt-realtime",
                ("api.openai.com",),
            ).startswith("wss://api.openai.com/")
        )
        self.assertTrue(
            validate_bridge_ws_url(
                "wss://generativelanguage.googleapis.com/ws/foo",
                ("generativelanguage.googleapis.com",),
            ).startswith("wss://generativelanguage.googleapis.com/")
        )

        bad_urls = [
            "",
            "ws://evil.example/v1/realtime",
            "wss://evil.example/v1/realtime",
            "wss://api.openai.com@evil.example/v1/realtime",
            "wss://generativelanguage.googleapis.com/ws?key=SECRET",
            "wss://api.openai.com/v1/realtime?token=SECRET",
            "wss://api.openai.com/v1/realtime#frag",
            "wss://api.openai.com/v1/realtime\r\nInjected: 1",
            "http://api.openai.com/v1/realtime",
            "ws://127.0.0.1:9999/ws",  # rejected without allow_insecure_localhost=True
        ]
        for bad in bad_urls:
            with self.assertRaises(ValueError, msg=f"Should reject {bad!r}"):
                validate_bridge_ws_url(
                    bad,
                    ("api.openai.com", "generativelanguage.googleapis.com"),
                    allow_insecure_localhost=False,
                )

        # Even with allow_insecure_localhost=True, credential query params MUST be rejected
        with self.assertRaises(ValueError):
            validate_bridge_ws_url(
                "ws://127.0.0.1:9999/ws?key=LEAKED",
                ("generativelanguage.googleapis.com",),
                allow_insecure_localhost=True,
            )

        # Constructors enforce validation
        with self.assertRaises(ValueError):
            OpenAIRealtimeBridge(api_key="sk-test", ws_url="wss://evil.example/ws")
        with self.assertRaises(ValueError):
            GeminiLiveBridge(api_key="AIza-test", ws_url="wss://generativelanguage.googleapis.com/ws?key=BAD")

    def test_gemini_ga_default_handshake_gating_and_goaway(self) -> None:
        import websockets

        self.assertEqual(DEFAULT_GEMINI_LIVE_MODEL, "models/gemini-live-1")

        async def _run_gating() -> None:
            received_before_setup_complete: List[Dict[str, Any]] = []
            received_after_setup_complete: List[Dict[str, Any]] = []
            setup_sent = asyncio.Event()

            async def server_handler(ws: Any) -> None:
                first = json.loads(await asyncio.wait_for(ws.recv(), timeout=3.0))
                self.assertIn("setup", first)
                self.assertEqual(first["setup"]["model"], "models/gemini-live-1")
                # Hold setupComplete for 200ms to prove bridge does NOT send goal/audio/video yet
                try:
                    while True:
                        raw = await asyncio.wait_for(ws.recv(), timeout=0.2)
                        received_before_setup_complete.append(json.loads(raw))
                except asyncio.TimeoutError:
                    pass
                await ws.send(json.dumps({"setupComplete": {}}))
                setup_sent.set()
                # Expect initial goal + audio chunk now
                deadline = time.monotonic() + 2.0
                while time.monotonic() < deadline and len(received_after_setup_complete) < 2:
                    raw = await asyncio.wait_for(ws.recv(), timeout=2.0)
                    received_after_setup_complete.append(json.loads(raw))
                await ws.send(json.dumps({"goAway": {"timeLeft": "1s"}}))
                await asyncio.sleep(0.05)
                await ws.close()

            async with websockets.serve(server_handler, "127.0.0.1", 0) as srv:
                port = srv.sockets[0].getsockname()[1]
                client = _RaisingTypeErrorClient()
                audio_io = AsyncQueueAudioIO(output_sink=FakeAudioOutSink())
                await audio_io.input_queue.put(b"\x00\x00" * 160)
                bridge = GeminiLiveBridge(
                    api_key="AIza-gate-test",
                    ws_url=f"ws://127.0.0.1:{port}/ws",
                    client=client,  # type: ignore[arg-type]
                    audio_io=audio_io,
                    allow_insecure_localhost=True,
                )
                await bridge.run(goal="hello after setup", enable_video=False)
                self.assertTrue(setup_sent.is_set())
                self.assertEqual(
                    received_before_setup_complete,
                    [],
                    "ZERO messages may be sent before setupComplete!",
                )
                self.assertTrue(any("clientContent" in m for m in received_after_setup_complete))
                self.assertTrue(any("realtimeInput" in m for m in received_after_setup_complete))

            # Pre-setup server error must fail cleanly
            async def error_handler(ws: Any) -> None:
                _ = await asyncio.wait_for(ws.recv(), timeout=3.0)
                await ws.send(json.dumps({"error": {"message": "bad model"}}))
                await ws.close()

            async with websockets.serve(error_handler, "127.0.0.1", 0) as srv:
                port = srv.sockets[0].getsockname()[1]
                bridge = GeminiLiveBridge(
                    api_key="AIza-err-test",
                    model="models/gemini-custom-override",
                    ws_url=f"ws://127.0.0.1:{port}/ws",
                    client=_RaisingTypeErrorClient(),  # type: ignore[arg-type]
                    audio_io=AsyncQueueAudioIO(output_sink=FakeAudioOutSink()),
                    allow_insecure_localhost=True,
                    setup_timeout_secs=3.0,
                )
                self.assertEqual(bridge.model, "models/gemini-custom-override")
                with self.assertRaises(RuntimeError) as ctx:
                    await bridge.run(goal="should not send", enable_video=False)
                self.assertIn("setup rejected", str(ctx.exception).lower())

            # Early disconnect before setupComplete must fail immediately (not hang until timeout)
            async def close_early_handler(ws: Any) -> None:
                _ = await asyncio.wait_for(ws.recv(), timeout=3.0)
                await ws.close()

            async with websockets.serve(close_early_handler, "127.0.0.1", 0) as srv:
                port = srv.sockets[0].getsockname()[1]
                t0 = time.monotonic()
                bridge = GeminiLiveBridge(
                    api_key="AIza-close-test",
                    ws_url=f"ws://127.0.0.1:{port}/ws",
                    client=_RaisingTypeErrorClient(),  # type: ignore[arg-type]
                    audio_io=AsyncQueueAudioIO(output_sink=FakeAudioOutSink()),
                    allow_insecure_localhost=True,
                    setup_timeout_secs=10.0,
                )
                with self.assertRaises(RuntimeError) as ctx:
                    await bridge.run(goal="should not send", enable_video=False)
                self.assertLess(time.monotonic() - t0, 3.0)
                self.assertIn("closed before setupcomplete", str(ctx.exception).lower())

        asyncio.run(_run_gating())

    def test_p0_target_window_schema_validation(self) -> None:
        args = validate_tool_arguments(
            "machdive_act",
            {
                "steps": [
                    {
                        "op": "type",
                        "text": "hello",
                        "target_app": "Notepad",
                        "target_process": "notepad.exe",
                    },
                    {
                        "op": "paste",
                        "text": "world",
                        "target_app": "Notepad",
                        "target_process": "notepad.exe",
                    },
                ],
                "idempotency_key": "v325-p0-target-check",
            },
        )
        self.assertEqual(len(args["steps"]), 2)
        self.assertEqual(args["steps"][0]["target_process"], "notepad.exe")

    def test_zero_icacls_and_whoami_spawns_in_rust_crates(self) -> None:
        pattern = re.compile(r'Command::new\(\s*"(icacls|whoami)"\s*\)')
        hits: List[str] = []
        for rs_file in (ROOT / "crates").rglob("*.rs"):
            text = rs_file.read_text(encoding="utf-8", errors="ignore")
            for m in pattern.finditer(text):
                hits.append(f"{rs_file.relative_to(ROOT).as_posix()}: {m.group(0)}")
        self.assertEqual(hits, [], f"Forbidden subprocess spawns remain: {hits}")

    def test_hybrid_ed25519_cli_wal_and_live_daemon_enforcement(self) -> None:
        binary = find_native_binary()
        if binary is None:
            self.skipTest("machdive native binary not found")

        with tempfile.TemporaryDirectory(prefix="machdive_v325_cli_") as td:
            td_path = Path(td)
            prefix = td_path / "approver"
            kp_res = subprocess.run(
                [str(binary), "keygen", "--out", str(prefix)],
                capture_output=True,
                text=True,
                check=True,
            )
            kp_json = json.loads(kp_res.stdout)
            pub_hex = kp_json["public_key_hex"]
            self.assertEqual(len(pub_hex), 64)

            artifact = td_path / "bench.json"
            artifact.write_text('{"ok":true,"version":"3.2.5"}', encoding="utf-8")
            sig_path = td_path / "bench.json.sig"
            subprocess.run(
                [str(binary), "sign-file", str(artifact), "--key", f"{prefix}.key", "--out", str(sig_path)],
                capture_output=True,
                text=True,
                check=True,
            )
            verify_ok = subprocess.run(
                [str(binary), "verify-sig", str(artifact), "--sig", str(sig_path), "--pubkey", f"{prefix}.pub"],
                capture_output=True,
                text=True,
            )
            self.assertEqual(verify_ok.returncode, 0, verify_ok.stderr)

            artifact.write_text('{"ok":false,"version":"3.2.5"}', encoding="utf-8")
            verify_bad = subprocess.run(
                [str(binary), "verify-sig", str(artifact), "--sig", str(sig_path), "--pubkey", pub_hex],
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(verify_bad.returncode, 0)

            # Live daemon with --approval-pubkey + --require-physical-approval + --strict-audit
            port = 17488
            adm_tok = secrets.token_hex(32)
            wal_dir = td_path / "wal_sub"
            wal_path = wal_dir / "strict.jsonl"
            env = os.environ.copy()
            env["MACHDIVE_ADMIN_TOKEN"] = adm_tok
            proc = subprocess.Popen(
                [
                    str(binary),
                    "daemon",
                    "--port",
                    str(port),
                    "--fps",
                    "30",
                    "--idle-stop-secs",
                    "0",
                    "--audit-log",
                    str(wal_path),
                    "--strict-audit",
                    "--audit-ephemeral-key",
                    "--approval-pubkey",
                    str(f"{prefix}.pub"),
                    "--require-physical-approval",
                ],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                env=env,
            )
            home = os.environ.get("USERPROFILE") or os.environ.get("HOME") or str(Path.home())
            sp = Path(home) / ".machdive" / "session.json"
            sess = None
            try:
                deadline = time.monotonic() + 12.0
                while time.monotonic() < deadline:
                    if sp.is_file():
                        try:
                            d = json.loads(sp.read_text(encoding="utf-8"))
                            if d.get("port") == port and d.get("pid") == proc.pid:
                                sess = d
                                break
                        except Exception:
                            pass
                    time.sleep(0.05)
                self.assertIsNotNone(sess, "Daemon failed to start")
                assert sess is not None
                op_tok = sess["tokens"]["operator"]

                code, st = _http_json(f"http://127.0.0.1:{port}/status", token=op_tok)
                self.assertEqual(code, 200)
                self.assertTrue(st["safety"]["approval_pubkey_configured"])
                self.assertTrue(st["safety"]["require_physical_approval"])
                self.assertIsNotNone(st.get("audit_signing_pubkey"))

                # P0: mismatched target_process MUST be blocked
                code_act, act_res = _http_json(
                    f"http://127.0.0.1:{port}/act",
                    method="POST",
                    token=op_tok,
                    body={
                        "steps": [
                            {
                                "op": "type",
                                "text": "blocked",
                                "target_process": "__nonexistent_v325_process__.exe",
                            }
                        ],
                        "settle_after": False,
                        "return_observation": False,
                        "idempotency_key": f"v325-p0-{secrets.token_hex(8)}",
                    },
                )
                self.assertEqual(code_act, 200)
                self.assertFalse(act_res["ok"])
                self.assertIn("blocked keyboard input", str(act_res.get("blocked_reason", "")).lower())

                # Request approval -> approve without physical hotkey MUST return 428
                code_req, req_res = _http_json(
                    f"http://127.0.0.1:{port}/approval/request",
                    method="POST",
                    token=op_tok,
                    body={
                        "steps": [{"op": "close_window", "app": "Notepad"}],
                        "reason": "v325 test",
                        "idempotency_key": f"v325-req-{secrets.token_hex(8)}",
                    },
                )
                self.assertEqual(code_req, 200)
                req_id = req_res["approval"]["request_id"]
                code_dec, _ = _http_json(
                    f"http://127.0.0.1:{port}/approval/decide",
                    method="POST",
                    token=adm_tok,
                    body={"request_id": req_id, "approve": True, "idempotency_key": f"v325-dec-{secrets.token_hex(8)}"},
                )
                self.assertEqual(code_dec, 428)

                # Strict WAL chain MUST verify cleanly with daemon's signing pubkey
                audit_pub = st["audit_signing_pubkey"]
                wal_ok = subprocess.run(
                    [str(binary), "verify-audit", str(wal_path), "--pubkey", audit_pub],
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(wal_ok.returncode, 0, wal_ok.stderr)

                # 1-byte tamper in WAL MUST fail verify-audit
                tampered_path = td_path / "tampered.jsonl"
                raw_wal = wal_path.read_text(encoding="utf-8")
                self.assertIn("requested", raw_wal)
                tampered_path.write_text(raw_wal.replace("requested", "requXsted", 1), encoding="utf-8")
                wal_bad = subprocess.run(
                    [str(binary), "verify-audit", str(tampered_path), "--pubkey", audit_pub],
                    capture_output=True,
                    text=True,
                )
                self.assertNotEqual(wal_bad.returncode, 0)
            finally:
                try:
                    _http_json(f"http://127.0.0.1:{port}/stop", method="POST", token=adm_tok, body={})
                except Exception:
                    pass
                try:
                    proc.wait(timeout=3.0)
                except subprocess.TimeoutExpired:
                    proc.terminate()

    def test_verify_perf_gate_enforces_separated_v325_metrics(self) -> None:
        base_report = {
            "manifest": {
                "warmup_iterations": 5,
                "samples_per_metric": 35,
                "sustained_load_seconds": 600,
                "candidate_binary_sha256": "a" * 64,
                "baseline_binary_sha256": "b" * 64,
                "code_tree_sha256": "c" * 64,
                "code_tree_file_count": 10,
                "security_enabled": {
                    "rbac": True,
                    "privacy_ingress_redaction": True,
                    "hardware_hooks": True,
                    "host_origin_guard": True,
                    "strict_schema_validation": True,
                },
                "metric_definitions": {
                    "A_ttfa_bridge_ms": "bridge_only",
                    "H_observe_throughput_per_sec": "observe_only",
                    "H_real_agent_cycle_ms": "observe_decide_act",
                },
            },
            "baseline": {
                "version": "3.2.1",
                "screen": [1920, 1080],
                "capture_backend": "wgc",
                "metrics": {
                    k: {"n": 35, "p50": 100.0, "p99": 200.0}
                    for k in (
                        "A_ttfa_bridge_ms",
                        "B_tool_dispatch_start_ms",
                        "C_tool_round_trip_ms",
                        "D_observe_to_decision_ms",
                        "E_e2e_request_to_action_ms",
                        "F_barge_in_stop_ms",
                        "G_stream_encode_ms",
                        "G_frame_age_ms",
                        "H_loop_lag_ms",
                        "H_real_agent_cycle_ms",
                    )
                },
                "sustained": {
                    "duration_s": 600.0,
                    "agent_cycles": 100,
                    "agent_cycles_per_sec": 1.0,
                    "observe_throughput_per_sec": 1.0,
                    "real_agent_cycles": 100,
                    "dropped_frames": 10,
                    "streamed_fps": 30.0,
                    "streamed_frames": 18000,
                    "errors": 0,
                    "peak_audio_queue_depth": 4,
                },
            },
            "candidate": {
                "version": "3.2.5",
                "screen": [1920, 1080],
                "capture_backend": "wgc",
                "metrics": {
                    k: {"n": 35, "p50": 10.0, "p99": 20.0}
                    for k in (
                        "A_ttfa_bridge_ms",
                        "B_tool_dispatch_start_ms",
                        "C_tool_round_trip_ms",
                        "D_observe_to_decision_ms",
                        "E_e2e_request_to_action_ms",
                        "F_barge_in_stop_ms",
                        "G_stream_encode_ms",
                        "G_frame_age_ms",
                        "H_loop_lag_ms",
                        "H_real_agent_cycle_ms",
                    )
                },
                "sustained": {
                    "duration_s": 600.0,
                    "agent_cycles": 600,
                    "agent_cycles_per_sec": 6.0,
                    "observe_throughput_per_sec": 6.0,
                    "real_agent_cycles": 600,
                    "dropped_frames": 0,
                    "streamed_fps": 60.0,
                    "streamed_frames": 36000,
                    "errors": 0,
                    "peak_audio_queue_depth": 2,
                },
            },
        }
        ok_res = evaluate_perf_gate(
            base_report,
            expected_version="3.2.5",
            repo_root=ROOT,
            check_code_tree=False,
            check_companion_md=False,
        )
        self.assertTrue(ok_res["passed"], ok_res["failed_checks"])

        # Dropping H_real_agent_cycle_ms below 4x MUST fail closed even if observe throughput is 6x
        bad = copy.deepcopy(base_report)
        bad["candidate"]["metrics"]["H_real_agent_cycle_ms"]["p50"] = 50.0  # only 2x speedup
        bad_res = evaluate_perf_gate(
            bad,
            expected_version="3.2.5",
            repo_root=ROOT,
            check_code_tree=False,
            check_companion_md=False,
        )
        self.assertFalse(bad_res["passed"])
        self.assertTrue(any("gate_H_real_agent_cycle_ms" in f for f in bad_res["failed_checks"]))


if __name__ == "__main__":
    unittest.main()
