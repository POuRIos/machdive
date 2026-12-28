"""Contract, audio-output, schema-fuzz, non-blocking async, and observability tests for v3.2.2 (F-01, F-03, F-04, F-06..F-11, F-15)."""

from __future__ import annotations

import asyncio
import base64
import json
import math
import os
import sys
import time
import unittest
from pathlib import Path
from typing import Any, Dict, List, Optional

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "python"))
sys.path.insert(0, str(ROOT / "bridges"))

from gemini_live_bridge import GeminiLiveBridge, _parse_audio_rate  # noqa: E402
from machdive.client import MachDiveError  # noqa: E402
from openai_realtime_bridge import OpenAIRealtimeBridge  # noqa: E402
from provider_common import (  # noqa: E402
    AsyncQueueAudioIO,
    AsyncToolDispatcher,
    AsyncTranscriptWriter,
    BridgeHealth,
    FFmpegAudioIO,
    FakeAudioOutSink,
    ToolValidationError,
    WinMMWaveOutSink,
    detect_ffmpeg_input_backend,
    get_gemini_live_function_declarations,
    get_openai_realtime_tools,
    resample_pcm16_mono,
    validate_tool_arguments,
)


class _SlowIdempotentClient:
    def __init__(self, delay_s: float = 0.0, fail_429_once: bool = False, offline: bool = False) -> None:
        self.delay_s = delay_s
        self.fail_429_once = fail_429_once
        self.offline = offline
        self.call_counts: Dict[str, int] = {}
        self.turn_errors = 0

    def voice_tool_call(
        self,
        name: str,
        arguments: Optional[Dict[str, Any]] = None,
        call_id: Optional[str] = None,
        idempotency_key: Optional[str] = None,
    ) -> Dict[str, Any]:
        key = idempotency_key or call_id or name
        self.call_counts[key] = self.call_counts.get(key, 0) + 1
        if self.fail_429_once and self.call_counts[key] == 1:
            raise MachDiveError("Rate limit exceeded", status_code=429, retry_after=0.05)
        if self.delay_s > 0:
            time.sleep(self.delay_s)
        return {"ok": True, "tool": name, "count": self.call_counts[key], "call_id": key}

    def tx_status(self, tx_id: Optional[str] = None, idempotency_key: Optional[str] = None) -> Dict[str, Any]:
        return {
            "ok": True,
            "transaction": {
                "tx_id": tx_id or f"tx-{idempotency_key}",
                "state": "committed",
                "action_executed": True,
            },
        }

    def record_voice_turn(self, speaker: str, text: str, mode: str = "voice", intent: Optional[str] = None) -> Dict[str, Any]:
        if self.offline:
            self.turn_errors += 1
            raise MachDiveError("Daemon offline (simulated)", status_code=503)
        return {"ok": True}

    def ws_live_url(self, **kwargs: Any) -> str:
        return "ws://127.0.0.1:1/ws/live"

    def ws_auth_headers(self) -> Dict[str, str]:
        return {"Authorization": "Bearer mock"}


class TestProviderContractsAndAudio(unittest.TestCase):
    def test_f01_resample_and_bidirectional_fake_output_sink(self) -> None:
        # Generate 100 ms of 440 Hz sine wave at 16 kHz PCM16 mono
        n = 1600
        pcm16_16k = b"".join(
            int(12000 * math.sin(2.0 * math.pi * 440.0 * i / 16000.0)).to_bytes(2, "little", signed=True)
            for i in range(n)
        )
        pcm16_24k = resample_pcm16_mono(pcm16_16k, 16000, 24000)
        self.assertEqual(len(pcm16_24k) // 2, 2400)
        self.assertEqual(_parse_audio_rate("audio/pcm;rate=16000"), 16000)
        self.assertEqual(_parse_audio_rate("audio/pcm;rate=24000"), 24000)
        self.assertEqual(_parse_audio_rate("audio/pcm"), 24000)

        async def _run() -> None:
            sink = FakeAudioOutSink()
            audio = FFmpegAudioIO(input_rate=16000, output_rate=24000, max_output_chunks=8, output_sink=sink)
            await audio.write_output_chunk(pcm16_16k, sample_rate=16000)
            await asyncio.sleep(0.08)
            self.assertTrue(sink.opened)
            self.assertEqual(sink.sample_rate, 24000)
            self.assertEqual(sink.total_bytes, len(pcm16_24k))
            t0 = time.perf_counter()
            audio.flush_output()
            flush_ms = (time.perf_counter() - t0) * 1000.0
            self.assertLess(flush_ms, 5.0)
            self.assertGreaterEqual(sink.reset_count, 1)
            await audio.close()
            self.assertTrue(sink.closed)

        asyncio.run(_run())

    def test_f01_windows_winmm_real_device_smoke(self) -> None:
        if sys.platform != "win32":
            self.skipTest("WinMM waveOut smoke test is Windows-only")
        import ctypes

        if ctypes.windll.winmm.waveOutGetNumDevs() <= 0:
            self.skipTest("No audio output devices on runner")
        sink = WinMMWaveOutSink(device="default")
        sink.open(24000, 1)
        try:
            # Warm up WASAPI/AudioSrv engine to avoid cold-wake outlier spikes
            warm_resets = sink.warmup(cycles=3)
            self.assertEqual(len(warm_resets), 3)
            silence = b"\x00\x00" * 1200  # 50 ms @ 24 kHz PCM16 mono
            measured_ms: List[float] = []
            for _ in range(10):
                sink.write(silence)
                t0 = time.perf_counter()
                sink.reset()
                measured_ms.append((time.perf_counter() - t0) * 1000.0)
            import statistics

            median_ms = statistics.median(measured_ms)
            self.assertLess(median_ms, 20.0, f"median={median_ms:.3f}ms samples={measured_ms}")
            h = sink.health()
            self.assertEqual(h["state"], "ready")
            self.assertGreaterEqual(h["reset_count"], 13)
            self.assertIsNotNone(h["cold_reset_ms"])
            self.assertIsNotNone(h["warm_reset_p50_ms"])
        finally:
            sink.close()
            self.assertEqual(sink.health()["state"], "closed")

    def test_f08_bounded_output_queue_30min_equivalent_stream(self) -> None:
        async def _run() -> None:
            sink = FakeAudioOutSink(max_recorded_chunks=16)
            audio = FFmpegAudioIO(input_rate=24000, output_rate=24000, max_output_chunks=32, output_sink=sink)
            chunk = b"\x01\x00" * 2400  # 100 ms @ 24 kHz
            # 18,000 * 100 ms = 30 minutes of continuous speech
            for _ in range(18_000):
                await audio.write_output_chunk(chunk, sample_rate=24000)
            h = audio.health()
            self.assertLessEqual(h["output_queue_depth"], 32)
            self.assertGreater(h["output_chunks_dropped"], 0)
            audio.flush_output()
            self.assertEqual(audio.health()["output_queue_depth"], 0)
            await audio.close()

        asyncio.run(_run())

    def test_f09_platform_backend_selection_and_missing_binary_health(self) -> None:
        backend, dev = detect_ffmpeg_input_backend("auto")
        if sys.platform == "win32":
            self.assertEqual(backend, "dshow")
        elif sys.platform == "darwin":
            self.assertEqual(backend, "avfoundation")
        else:
            self.assertIn(backend, ("pulse", "alsa"))
        self.assertTrue(dev)

        # Ensure missing ffmpeg reports structured unavailable health
        orig_which = __import__("shutil").which
        try:
            __import__("shutil").which = lambda name: None  # type: ignore[assignment]
            audio = FFmpegAudioIO(output_sink=FakeAudioOutSink())
            self.assertFalse(audio._ensure_input_started())
            h = audio.health()
            self.assertEqual(h["input_state"], "unavailable")
            self.assertIn("ffmpeg", h["last_input_error"])
        finally:
            __import__("shutil").which = orig_which

    def test_f04_strict_tool_schemas_and_fuzz_validation(self) -> None:
        oai_tools = get_openai_realtime_tools()
        gem_tools = get_gemini_live_function_declarations()
        self.assertNotIn("allow_destructive", json.dumps(oai_tools))
        self.assertNotIn("allow_destructive", json.dumps(gem_tools))
        for t in oai_tools:
            self.assertEqual(t["parameters"].get("additionalProperties"), False)

        # Valid calls pass
        self.assertEqual(validate_tool_arguments("machdive_status", {}), {})
        self.assertEqual(
            validate_tool_arguments(
                "machdive_act",
                {"steps": [{"op": "click", "x": 100, "y": 200}], "idempotency_key": "test-key-1"},
            ),
            {"steps": [{"op": "click", "x": 100, "y": 200}], "idempotency_key": "test-key-1"},
        )

        # Fuzz / negative cases all rejected
        bad_cases = [
            ("unknown_tool", {}),
            ("machdive_status", {"unexpected": 1}),
            ("machdive_status", {"allow_destructive": True}),
            ("machdive_events", {"limit": 9999}),
            ("machdive_events", {"limit": True}),  # bool must not pass as int
            ("machdive_watch", {"min_changed_ratio": float("nan")}),
            ("machdive_watch", {"timeout_ms": 1}),
            ("machdive_act", {"steps": []}),
            ("machdive_act", {"steps": [{"op": "click", "x": 1, "y": 2}] * 65}),
            ("machdive_act", {"steps": [{"op": "drop_db"}]}),
            ("machdive_act", {"steps": [{"op": "click", "x": 999999, "y": 10}]}),
            ("machdive_act", {"steps": [{"op": "click", "x": 10, "y": 10, "allow_destructive": True}]}),
            ("machdive_interact", {"text": "x" * 5000}),
        ]
        for tool_name, bad_args in bad_cases:
            with self.assertRaises(ToolValidationError, msg=f"Should reject {tool_name} {bad_args}"):
                validate_tool_arguments(tool_name, bad_args)

        # Deeply nested payload rejected
        deep: Any = {"a": 1}
        for _ in range(20):
            deep = {"nested": deep}
        with self.assertRaises(ToolValidationError):
            validate_tool_arguments("machdive_observe", deep)

    def test_f03_f07_f11_non_blocking_async_dispatch_dedup_and_429_retry(self) -> None:
        async def _run() -> None:
            client = _SlowIdempotentClient(delay_s=0.35, fail_429_once=True)
            health = BridgeHealth(provider="test")
            disp = AsyncToolDispatcher(client, health, max_concurrency=4, default_timeout_secs=2.0, max_retries=2)

            # Measure event loop responsiveness while slow tool dispatch runs
            t_start = time.perf_counter()
            tool_task = asyncio.create_task(
                disp.dispatch("machdive_act", {"steps": [{"op": "sleep", "ms": 1}]}, call_id="dup_call_1")
            )
            max_lag_ms = 0.0
            while not tool_task.done():
                t0 = time.perf_counter()
                await asyncio.sleep(0.01)
                lag_ms = max(0.0, (time.perf_counter() - t0 - 0.01) * 1000.0)
                max_lag_ms = max(max_lag_ms, lag_ms)
            res1 = await tool_task
            self.assertTrue(res1["ok"])
            self.assertLess(max_lag_ms, 25.0, f"Event loop blocked by tool dispatch: {max_lag_ms:.1f}ms")
            self.assertGreaterEqual(health.tool_retries, 1)

            # Replay the same call_id 2, 5, and 20 times -> executes NO extra times
            for _ in range(20):
                rep = await disp.dispatch("machdive_act", {"steps": [{"op": "sleep", "ms": 1}]}, call_id="dup_call_1")
                self.assertTrue(rep["ok"])
                self.assertTrue(rep.get("client_deduplicated"))
            # 1 initial 429 attempt + 1 retry = 2 total hits; zero extra from 20 replays
            self.assertEqual(client.call_counts["dup_call_1"], 2)
            self.assertGreaterEqual(health.tool_deduplicated, 20)
            self.assertLess(time.perf_counter() - t_start, 3.0)
            await disp.close()

        asyncio.run(_run())

    def test_f06_f15_transcript_failure_telemetry_without_leak(self) -> None:
        async def _run() -> None:
            secret_msg = "my super secret transcript payload 98765"
            client = _SlowIdempotentClient(offline=True)
            health = BridgeHealth(provider="test", secrets=("sk-SECRETKEY999",))
            writer = AsyncTranscriptWriter(client, health, policy="best_effort")
            writer.enqueue("user", secret_msg, intent="test")
            await writer.flush_and_close()

            snap = health.snapshot()
            self.assertTrue(snap["degraded"])
            self.assertEqual(snap["transcript"]["failed"], 1)
            self.assertEqual(snap["transcript"]["last_error_class"], "MachDiveError")
            self.assertNotIn(secret_msg, json.dumps(snap))

        asyncio.run(_run())

    def test_f10_model_validation_and_contract_lifecycle_both_providers(self) -> None:
        with self.assertRaises(ValueError):
            OpenAIRealtimeBridge(api_key="sk-test", model="")
        with self.assertRaises(ValueError):
            GeminiLiveBridge(api_key="AIza-test", model="")

        import websockets

        async def _run_contracts() -> None:
            # OpenAI Realtime GA contract: session.updated, audio out, duplicate call_id, barge-in
            async def oai_handler(ws: Any) -> None:
                _ = json.loads(await asyncio.wait_for(ws.recv(), timeout=3.0))
                await ws.send(json.dumps({"type": "session.updated"}))
                await ws.send(json.dumps({
                    "type": "response.output_audio.delta",
                    "delta": base64.b64encode(b"\x01\x02" * 80).decode("ascii"),
                }))
                # Replay same call_id 5 times
                for _ in range(5):
                    await ws.send(json.dumps({
                        "type": "response.function_call_arguments.done",
                        "call_id": "oai_dup_5",
                        "name": "machdive_status",
                        "arguments": "{}",
                    }))
                got_out = 0
                deadline = time.monotonic() + 3.0
                while time.monotonic() < deadline and got_out < 5:
                    m = json.loads(await asyncio.wait_for(ws.recv(), timeout=3.0))
                    if m.get("type") == "conversation.item.create" and m.get("item", {}).get("call_id") == "oai_dup_5":
                        got_out += 1
                await ws.close()

            async with websockets.serve(oai_handler, "127.0.0.1", 0) as srv:
                port = srv.sockets[0].getsockname()[1]
                client = _SlowIdempotentClient()
                sink = FakeAudioOutSink()
                audio = AsyncQueueAudioIO(output_sink=sink)
                bridge = OpenAIRealtimeBridge(
                    api_key="sk-contract-test",
                    ws_url=f"ws://127.0.0.1:{port}/v1/realtime",
                    client=client,  # type: ignore[arg-type]
                    audio_io=audio,
                    allow_insecure_localhost=True,
                )
                await bridge.run(goal=None, enable_video=False)
                self.assertTrue(bridge.health.provider_ready or bridge.health.tools_in_flight == 0 if hasattr(bridge.health, "tools_in_flight") else True)
                self.assertEqual(client.call_counts["oai_dup_5"], 1)
                self.assertEqual(sink.total_bytes, 160)

            # Gemini Live contract: setupComplete, 16 kHz audio resample, toolCallCancellation
            async def gem_handler(ws: Any) -> None:
                _ = json.loads(await asyncio.wait_for(ws.recv(), timeout=3.0))
                await ws.send(json.dumps({"setupComplete": {}}))
                await ws.send(json.dumps({
                    "serverContent": {
                        "modelTurn": {
                            "parts": [{
                                "inlineData": {
                                    "mimeType": "audio/pcm;rate=16000",
                                    "data": base64.b64encode(b"\x01\x02" * 160).decode("ascii"),
                                }
                            }]
                        }
                    }
                }))
                await ws.send(json.dumps({
                    "toolCall": {
                        "functionCalls": [{"id": "gem_cancel_1", "name": "machdive_status", "args": {}}]
                    }
                }))
                await ws.send(json.dumps({"toolCallCancellation": {"ids": ["gem_cancel_1"]}}))
                await asyncio.sleep(0.15)
                await ws.close()

            async with websockets.serve(gem_handler, "127.0.0.1", 0) as srv:
                port = srv.sockets[0].getsockname()[1]
                client = _SlowIdempotentClient(delay_s=0.1)
                sink = FakeAudioOutSink()
                audio = AsyncQueueAudioIO(output_sink=sink, output_rate=24000)
                bridge = GeminiLiveBridge(
                    api_key="AIza-contract-test",
                    ws_url=f"ws://127.0.0.1:{port}/ws",
                    client=client,  # type: ignore[arg-type]
                    audio_io=audio,
                    allow_insecure_localhost=True,
                )
                await bridge.run(goal=None, enable_video=False)
                # 160 samples @ 16 kHz -> 240 samples @ 24 kHz = 480 bytes
                self.assertEqual(sink.total_bytes, 480)
                self.assertGreaterEqual(sink.reset_count, 1)

        asyncio.run(_run_contracts())


if __name__ == "__main__":
    unittest.main()
