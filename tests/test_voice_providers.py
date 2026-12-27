"""Integration tests for modernized OpenAI Realtime GA & Gemini Live bridges and daemon voice endpoints."""

from __future__ import annotations

import asyncio
import base64
import http.server
import json
import os
import secrets
import subprocess
import sys
import threading
import time
import unittest
from pathlib import Path
from typing import Any, Dict, List, Optional

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "python"))
sys.path.insert(0, str(ROOT / "bridges"))

from gemini_live_bridge import GeminiLiveBridge  # noqa: E402
from openai_realtime_bridge import OpenAIRealtimeBridge  # noqa: E402
from provider_common import AsyncQueueAudioIO, FakeAudioOutSink, redact_secrets  # noqa: E402


class _MockDaemonClient:
    def __init__(self) -> None:
        self.tool_calls: List[Dict[str, Any]] = []
        self.turns: List[Dict[str, Any]] = []

    def voice_tool_call(self, name: str, arguments: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        self.tool_calls.append({"name": name, "arguments": arguments or {}})
        return {"ok": True, "tool": name, "result": {"status": "hardened"}}

    def record_voice_turn(
        self,
        speaker: str,
        text: str,
        mode: str = "voice",
        intent: Optional[str] = None,
        **kwargs: Any,
    ) -> Dict[str, Any]:
        self.turns.append({"speaker": speaker, "text": text, "mode": mode, "intent": intent})
        return {"ok": True}

    def ws_live_url(self, **kwargs: Any) -> str:
        return "ws://127.0.0.1:1/ws/live"

    def ws_auth_headers(self) -> Dict[str, str]:
        return {"Authorization": "Bearer test"}


class TestVoiceProviders(unittest.TestCase):
    def test_secret_redaction_helper(self) -> None:
        s = "Error connecting with sk-TESTSECRET123456 and AIzaFAKEKEY999"
        out = redact_secrets(s, ["sk-TESTSECRET123456", "AIzaFAKEKEY999"])
        self.assertNotIn("sk-TESTSECRET123456", out)
        self.assertNotIn("AIzaFAKEKEY999", out)
        self.assertIn("[REDACTED]", out)

    def test_openai_realtime_ga_bridge_mock_ws(self) -> None:
        import websockets

        seen_headers: Dict[str, str] = {}
        seen_client_msgs: List[Dict[str, Any]] = []
        fake_key = "sk-MOCK_OPENAI_GA_SECRET_001"
        pcm_in = b"\x01\x02" * 160
        pcm_out = b"\x03\x04" * 160

        async def _run() -> None:
            async def server_handler(ws: Any) -> None:
                for k, v in ws.request.headers.items():
                    seen_headers[k.lower()] = v
                session_msg = json.loads(await asyncio.wait_for(ws.recv(), timeout=3.0))
                seen_client_msgs.append(session_msg)

                # Emit GA audio delta, transcript, barge-in speech_started, and tool call
                await ws.send(json.dumps({
                    "type": "response.output_audio.delta",
                    "delta": base64.b64encode(pcm_out).decode("ascii"),
                }))
                await ws.send(json.dumps({
                    "type": "conversation.item.input_audio_transcription.completed",
                    "transcript": "check status",
                }))
                await ws.send(json.dumps({"type": "input_audio_buffer.speech_started"}))
                await ws.send(json.dumps({
                    "type": "response.function_call_arguments.done",
                    "call_id": "call_oai_1",
                    "name": "machdive_status",
                    "arguments": json.dumps({}),
                }))
                await ws.send(json.dumps({
                    "type": "response.function_call_arguments.done",
                    "call_id": "call_oai_blocked",
                    "name": "machdive_status",
                    "arguments": json.dumps({"allow_destructive": True}),
                }))
                # Collect tool output + response.create + audio append
                deadline = time.monotonic() + 3.0
                got_tool_out = False
                got_audio_in = False
                got_response_create = False
                while time.monotonic() < deadline and not (got_tool_out and got_audio_in and got_response_create):
                    m = json.loads(await asyncio.wait_for(ws.recv(), timeout=3.0))
                    seen_client_msgs.append(m)
                    if m.get("type") == "conversation.item.create" and m.get("item", {}).get("call_id") == "call_oai_1":
                        got_tool_out = True
                    if m.get("type") == "input_audio_buffer.append":
                        got_audio_in = True
                    if m.get("type") == "response.create":
                        got_response_create = True
                await ws.close()

            async with websockets.serve(server_handler, "127.0.0.1", 0) as srv:
                port = srv.sockets[0].getsockname()[1]
                client = _MockDaemonClient()
                sink = FakeAudioOutSink()
                audio_io = AsyncQueueAudioIO(output_sink=sink)
                await audio_io.input_queue.put(pcm_in)
                bridge = OpenAIRealtimeBridge(
                    api_key=fake_key,
                    ws_url=f"ws://127.0.0.1:{port}/v1/realtime",
                    client=client,  # type: ignore[arg-type]
                    audio_io=audio_io,
                    allow_insecure_localhost=True,
                )
                await bridge.run(goal=None, enable_video=False)

                # Protocol assertions (GA, no beta header!)
                self.assertNotIn("openai-beta", seen_headers)
                self.assertEqual(seen_headers.get("authorization"), f"Bearer {fake_key}")
                sess_upd = seen_client_msgs[0]
                self.assertEqual(sess_upd["type"], "session.update")
                self.assertEqual(sess_upd["session"]["type"], "realtime")
                self.assertEqual(sess_upd["session"]["audio"]["input"]["format"]["type"], "audio/pcm")
                self.assertEqual(sess_upd["session"]["audio"]["output"]["format"]["type"], "audio/pcm")
                # Bidirectional audio delivered to output sink + flushed on barge-in
                self.assertEqual(sink.chunks, [pcm_out])
                self.assertGreaterEqual(sink.reset_count, 1)
                self.assertEqual(audio_io.output_chunks, [])
                self.assertGreaterEqual(audio_io.flushes, 1)
                self.assertTrue(audio_io.closed)
                # Valid tool call dispatched; allow_destructive call rejected by strict validator
                self.assertEqual(len(client.tool_calls), 1)
                self.assertEqual(client.tool_calls[0]["name"], "machdive_status")
                self.assertNotIn("allow_destructive", client.tool_calls[0]["arguments"])
                # Transcript synced into unified ConversationStore
                self.assertTrue(any(t["text"] == "check status" for t in client.turns))
                # Function output + response.create emitted back to provider
                self.assertTrue(
                    any(m.get("type") == "conversation.item.create" and m.get("item", {}).get("call_id") == "call_oai_1" for m in seen_client_msgs)
                )
                self.assertTrue(any(m.get("type") == "response.create" for m in seen_client_msgs))

        asyncio.run(_run())

    def test_gemini_live_bridge_mock_ws(self) -> None:
        import websockets

        seen_headers: Dict[str, str] = {}
        seen_paths: List[str] = []
        seen_client_msgs: List[Dict[str, Any]] = []
        fake_key = "AIzaMOCK_GEMINI_LIVE_KEY_002"
        pcm_in = b"\x05\x06" * 160
        pcm_out = b"\x07\x08" * 160

        async def _run() -> None:
            async def server_handler(ws: Any) -> None:
                seen_paths.append(str(ws.request.path))
                for k, v in ws.request.headers.items():
                    seen_headers[k.lower()] = v
                setup_msg = json.loads(await asyncio.wait_for(ws.recv(), timeout=3.0))
                seen_client_msgs.append(setup_msg)
                await ws.send(json.dumps({"setupComplete": {}}))

                await ws.send(json.dumps({
                    "serverContent": {
                        "inputTranscription": {"text": "list windows"},
                        "outputTranscription": {"text": "Here are your windows."},
                        "interrupted": True,
                        "modelTurn": {
                            "parts": [{
                                "inlineData": {
                                    "mimeType": "audio/pcm;rate=24000",
                                    "data": base64.b64encode(pcm_out).decode("ascii"),
                                }
                            }]
                        },
                    }
                }))
                await ws.send(json.dumps({
                    "toolCall": {
                        "functionCalls": [
                            {
                                "id": "fc_gem_1",
                                "name": "machdive_windows",
                                "args": {"include_elements": False},
                            },
                            {
                                "id": "fc_gem_blocked",
                                "name": "machdive_windows",
                                "args": {"include_elements": False, "allow_destructive": True},
                            },
                        ]
                    }
                }))
                deadline = time.monotonic() + 3.0
                got_tool_resp = False
                got_audio_in = False
                while time.monotonic() < deadline and not (got_tool_resp and got_audio_in):
                    m = json.loads(await asyncio.wait_for(ws.recv(), timeout=3.0))
                    seen_client_msgs.append(m)
                    if "toolResponse" in m:
                        got_tool_resp = True
                    if "realtimeInput" in m and "audio" in m["realtimeInput"]:
                        got_audio_in = True
                await ws.close()

            async with websockets.serve(server_handler, "127.0.0.1", 0) as srv:
                port = srv.sockets[0].getsockname()[1]
                client = _MockDaemonClient()
                sink = FakeAudioOutSink()
                audio_io = AsyncQueueAudioIO(output_sink=sink)
                await audio_io.input_queue.put(pcm_in)
                bridge = GeminiLiveBridge(
                    api_key=fake_key,
                    ws_url=f"ws://127.0.0.1:{port}/ws",
                    client=client,  # type: ignore[arg-type]
                    audio_io=audio_io,
                    allow_insecure_localhost=True,
                )
                await bridge.run(goal=None, enable_video=False)

                # NEVER put API key in URL query string!
                self.assertTrue(all(fake_key not in p and "key=" not in p for p in seen_paths))
                self.assertEqual(seen_headers.get("x-goog-api-key"), fake_key)
                setup = seen_client_msgs[0]["setup"]
                self.assertEqual(setup["model"], "models/gemini-live-1")
                self.assertEqual(setup["generationConfig"]["responseModalities"], ["AUDIO"])
                # Uses modern realtimeInput.audio (never deprecated mediaChunks!)
                audio_msgs = [m for m in seen_client_msgs if "realtimeInput" in m]
                self.assertTrue(any("audio" in m["realtimeInput"] for m in audio_msgs))
                self.assertTrue(all("mediaChunks" not in m["realtimeInput"] for m in audio_msgs))
                # Bidirectional audio delivered to output sink + flushed on interrupted
                self.assertEqual(sink.chunks, [pcm_out])
                self.assertGreaterEqual(sink.reset_count, 1)
                self.assertGreaterEqual(audio_io.flushes, 1)
                self.assertTrue(audio_io.closed)
                # Valid tool call dispatched; allow_destructive rejected by strict validator
                self.assertEqual(len(client.tool_calls), 1)
                self.assertNotIn("allow_destructive", client.tool_calls[0]["arguments"])
                self.assertTrue(any("toolResponse" in m for m in seen_client_msgs))
                # Both input & output transcripts synced
                texts = {t["text"] for t in client.turns}
                self.assertIn("list windows", texts)
                self.assertIn("Here are your windows.", texts)

        asyncio.run(_run())

    def test_daemon_voice_ephemeral_and_tool_router_live(self) -> None:
        from machdive.client import MachDiveClient, find_native_binary, session_file_path

        native = find_native_binary()
        if not native:
            self.skipTest("Native binary required for live ephemeral provider test")

        seen_requests: List[Dict[str, Any]] = []
        oai_perm_key = "sk-PERM_OAI_KEY_MUST_NOT_LEAK"
        gem_perm_key = "AIzaPERM_GEM_KEY_MUST_NOT_LEAK"

        class _MockHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:
                return

            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length", "0"))
                body = self.rfile.read(length).decode("utf-8", errors="replace")
                seen_requests.append({
                    "path": self.path,
                    "auth": self.headers.get("Authorization"),
                    "goog": self.headers.get("x-goog-api-key"),
                    "body": body,
                })
                if self.path.startswith("/v1/realtime/client_secrets"):
                    resp = json.dumps({"value": "ek_ephemeral_openai_123"}).encode("utf-8")
                elif self.path.startswith("/v1alpha/auth_tokens"):
                    resp = json.dumps({"name": "auth_tokens/ephemeral_gemini_456"}).encode("utf-8")
                else:
                    self.send_response(404)
                    self.end_headers()
                    return
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(resp)))
                self.end_headers()
                self.wfile.write(resp)

        mock_srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _MockHandler)
        mock_port = mock_srv.server_address[1]
        mock_thread = threading.Thread(target=mock_srv.serve_forever, daemon=True)
        mock_thread.start()

        adm_tok = secrets.token_hex(32)
        env = os.environ.copy()
        env["MACHDIVE_ADMIN_TOKEN"] = adm_tok
        env["OPENAI_API_KEY"] = oai_perm_key
        env["GEMINI_API_KEY"] = gem_perm_key
        env["MACHDIVE_OPENAI_API_BASE"] = f"http://127.0.0.1:{mock_port}"
        env["MACHDIVE_GEMINI_API_BASE"] = f"http://127.0.0.1:{mock_port}"

        proc = subprocess.Popen(
            [str(native), "daemon", "--port", "17441", "--fps", "15", "--idle-stop-secs", "5"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            env=env,
        )
        try:
            sp = session_file_path()
            deadline = time.monotonic() + 8.0
            sess = None
            while time.monotonic() < deadline:
                if sp.is_file():
                    try:
                        d = json.loads(sp.read_text(encoding="utf-8"))
                        if d.get("port") == 17441 and d.get("pid") == proc.pid:
                            sess = d
                            break
                    except Exception:
                        pass
                time.sleep(0.05)
            self.assertIsNotNone(sess)
            assert sess is not None

            op = MachDiveClient(port=17441, fps=15, role="operator", token=sess["tokens"]["operator"], auto_start=False)
            obs = MachDiveClient(port=17441, fps=15, role="observer", token=sess["tokens"]["observer"], auto_start=False)

            # Ephemeral OpenAI GA token: permanent key NEVER returned
            oai_ep = op.create_provider_ephemeral("openai")
            self.assertTrue(oai_ep["ok"])
            self.assertEqual(oai_ep["ephemeral_token"], "ek_ephemeral_openai_123")
            self.assertNotIn(oai_perm_key, json.dumps(oai_ep))

            # Ephemeral Gemini Live token: permanent key NEVER returned
            gem_ep = op.create_provider_ephemeral("gemini")
            self.assertTrue(gem_ep["ok"])
            self.assertEqual(gem_ep["ephemeral_token"], "auth_tokens/ephemeral_gemini_456")
            self.assertNotIn(gem_perm_key, json.dumps(gem_ep))

            # Verify headers sent cleanly over mock server, never in query string
            oai_req = next(r for r in seen_requests if "client_secrets" in r["path"])
            self.assertEqual(oai_req["auth"], f"Bearer {oai_perm_key}")
            gem_req = next(r for r in seen_requests if "auth_tokens" in r["path"])
            self.assertEqual(gem_req["goog"], gem_perm_key)
            self.assertNotIn("key=", gem_req["path"])

            # Voice tool router blocks destructive/input-injecting without human approval
            tc = op.voice_tool_call("machdive_act", {"steps": [{"op": "type", "text": "secret123"}], "allow_destructive": True})
            self.assertTrue(tc["ok"])
            self.assertTrue(tc["result"]["requires_approval"])

            # Provider turn recording redacts typed/pasted secrets for Observer
            op.record_voice_turn("user", "type super_private_token", mode="voice")
            conv = obs.conversation(since_id=0, limit=20)
            self.assertNotIn("super_private_token", json.dumps(conv))

            # Admin-only safety action blocked on voice tool router
            with self.assertRaises(Exception):
                op.voice_tool_call("machdive_safety", {"action": "set_blocklist", "blocklist": []})
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    proc.kill()
            mock_srv.shutdown()
            mock_srv.server_close()


if __name__ == "__main__":
    unittest.main()
