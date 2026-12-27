"""Google Gemini Live (`BidiGenerateContent`) bidirectional audio & vision bridge for MachDive v3.2.5.

Protocol summary:
- Endpoint: `wss://generativelanguage.googleapis.com/ws/google.ai.generativelanguage.v1beta.GenerativeService.BidiGenerateContent`
- Auth: `x-goog-api-key: <GEMINI_API_KEY>` WebSocket header (NEVER `?key=...` in the URL!)
- Input audio: `realtimeInput.audio` (`audio/pcm;rate=16000`) — never deprecated `mediaChunks`
- Output audio: `serverContent.modelTurn.parts[].inlineData` (parses actual `rate=` from `mimeType`
  and routes/resamples to real speaker playback!)
- Barge-in: immediately flushes output playback on `serverContent.interrupted === true`
- Non-blocking tool calls: `AsyncToolDispatcher` (dedup via `call_id`, bounded concurrency, deadline)
- Tool cancellation: `toolCallCancellation` cancels in-flight dispatch & checks committed state
- Non-blocking transcript persistence: `AsyncTranscriptWriter` with redacted error telemetry
- Stream staleness safeguard: rejects stale / privacy-suppressed `/ws/live` binary frames
"""

from __future__ import annotations

import asyncio
import base64
import json
import os
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "python"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from machdive import MachDiveClient  # noqa: E402
from provider_common import (  # noqa: E402
    AsyncToolDispatcher,
    AsyncTranscriptWriter,
    AudioBridgeIO,
    BridgeHealth,
    FFmpegAudioIO,
    get_gemini_live_function_declarations,
    redact_secrets,
    validate_bridge_ws_url,
)

DEFAULT_GEMINI_LIVE_MODEL = "models/gemini-live-1"
GEMINI_LIVE_WS = (
    "wss://generativelanguage.googleapis.com/ws/"
    "google.ai.generativelanguage.v1beta.GenerativeService.BidiGenerateContent"
)

_RATE_RE = re.compile(r"rate\s*=\s*(\d+)", re.IGNORECASE)


def _parse_audio_rate(mime_type: str, default_rate: int = 24000) -> int:
    m = _RATE_RE.search(mime_type or "")
    if not m:
        return default_rate
    try:
        rate = int(m.group(1))
        return rate if 8000 <= rate <= 96000 else default_rate
    except ValueError:
        return default_rate


class GeminiLiveBridge:
    """Modern Gemini Live bidirectional native-audio & vision bridge with real speaker playback."""

    def __init__(
        self,
        api_key: str,
        model: str = DEFAULT_GEMINI_LIVE_MODEL,
        voice_name: str = "Aoede",
        ws_url: Optional[str] = None,
        client: Optional[MachDiveClient] = None,
        audio_io: Optional[AudioBridgeIO] = None,
        fps: int = 4,
        mode: str = "delta",
        transcript_policy: str = "best_effort",
        allow_insecure_localhost: bool = False,
        setup_timeout_secs: float = 10.0,
    ) -> None:
        if not api_key or not api_key.strip():
            raise ValueError("GEMINI_API_KEY must be provided")
        self._api_key = api_key.strip()
        self.model = model.strip() if model else ""
        if not self.model:
            raise ValueError("Gemini Live model name must be non-empty")
        self.voice_name = voice_name.strip() if voice_name else ""
        if not self.voice_name:
            raise ValueError("Gemini Live voice name must be non-empty")
        # NEVER append ?key=... to ws_url! Credentials travel strictly in request headers.
        raw_url = (ws_url or os.environ.get("GEMINI_LIVE_URL") or GEMINI_LIVE_WS).strip()
        self.ws_url = validate_bridge_ws_url(
            raw_url,
            allowed_hosts=("generativelanguage.googleapis.com",),
            allow_insecure_localhost=allow_insecure_localhost,
        )
        self.setup_timeout_secs = max(0.5, float(setup_timeout_secs))
        self.client = client or MachDiveClient(role="operator")
        self.audio_io = audio_io or FFmpegAudioIO(input_rate=16000, output_rate=24000, chunk_bytes=3200)
        self.fps = max(1, min(10, fps))
        self.mode = mode
        self.health = BridgeHealth(provider="gemini_live", secrets=(self._api_key,))
        self.dispatcher = AsyncToolDispatcher(self.client, self.health)
        self.transcripts = AsyncTranscriptWriter(self.client, self.health, policy=transcript_policy)
        self._ws: Any = None
        self._ws_send_lock = asyncio.Lock()
        self._bg_tasks: set[asyncio.Task[Any]] = set()
        self._setup_complete_event: Optional[asyncio.Event] = None
        self._setup_error: Optional[str] = None
        self._go_away_received = False
        self._stopped = False

    def health_snapshot(self) -> Dict[str, Any]:
        return self.health.snapshot(self.audio_io.health())

    def auth_headers(self) -> Dict[str, str]:
        return {"x-goog-api-key": self._api_key}

    async def _ws_send_json(self, ws: Any, payload: Dict[str, Any]) -> None:
        raw = json.dumps(payload)
        async with self._ws_send_lock:
            await ws.send(raw)

    def build_setup_payload(self, instruction: Optional[str] = None) -> Dict[str, Any]:
        return {
            "setup": {
                "model": self.model,
                "generationConfig": {
                    "responseModalities": ["AUDIO"],
                    "speechConfig": {
                        "voiceConfig": {
                            "prebuiltVoiceConfig": {
                                "voiceName": self.voice_name,
                            }
                        }
                    },
                },
                "inputAudioTranscription": {},
                "outputAudioTranscription": {},
                "tools": [
                    {
                        "functionDeclarations": get_gemini_live_function_declarations(),
                    }
                ],
                "systemInstruction": {
                    "parts": [
                        {
                            "text": instruction
                            or (
                                "You are MachDive Sentinel Velocity, a real-time desktop voice assistant. "
                                "Use the declared MachDive tools to observe and interact with the desktop. "
                                "Never attempt to bypass human approvals or safety controls."
                            )
                        }
                    ]
                },
            }
        }

    async def interrupt(self) -> None:
        self.audio_io.flush_output()

    async def _dispatch_batch_and_reply(self, ws: Any, function_calls: List[Dict[str, Any]]) -> None:
        async def _one(fc: Dict[str, Any]) -> Dict[str, Any]:
            call_id = str(fc.get("id", ""))
            name = str(fc.get("name", ""))
            args = fc.get("args", {})
            result = await self.dispatcher.dispatch(name, args, call_id=call_id)
            return {"id": call_id, "name": name, "response": result}

        responses = list(await asyncio.gather(*(_one(fc) for fc in function_calls)))
        if responses:
            try:
                await self._ws_send_json(ws, {"toolResponse": {"functionResponses": responses}})
            except Exception as exc:
                self.health.set_error(exc)

    async def _handle_server_message(self, ws: Any, data: Dict[str, Any]) -> None:
        if "setupComplete" in data:
            self.health.provider_ready = True
            self.health.provider_state = "ready"
            if self._setup_complete_event is not None:
                self._setup_complete_event.set()

        if "goAway" in data:
            self._go_away_received = True
            self.health.provider_state = "go_away"
            self._stopped = True
            return

        sc = data.get("serverContent")
        if isinstance(sc, dict):
            if sc.get("interrupted"):
                self.audio_io.flush_output()
            in_tr = sc.get("inputTranscription")
            if isinstance(in_tr, dict) and in_tr.get("text"):
                self.transcripts.enqueue("user", str(in_tr["text"]), intent="provider_transcription")
            out_tr = sc.get("outputTranscription")
            if isinstance(out_tr, dict) and out_tr.get("text"):
                self.transcripts.enqueue("assistant", str(out_tr["text"]), intent="provider_reply")
            model_turn = sc.get("modelTurn")
            if isinstance(model_turn, dict):
                for part in model_turn.get("parts", []):
                    inline = part.get("inlineData")
                    if isinstance(inline, dict) and inline.get("data"):
                        mime = str(inline.get("mimeType", "")).lower()
                        if mime.startswith("audio/"):
                            rate = _parse_audio_rate(mime, default_rate=24000)
                            await self.audio_io.write_output_chunk(
                                base64.b64decode(inline["data"]),
                                sample_rate=rate,
                            )

        tool_call = data.get("toolCall")
        if isinstance(tool_call, dict):
            fcs = tool_call.get("functionCalls", [])
            if isinstance(fcs, list) and fcs:
                task = asyncio.create_task(self._dispatch_batch_and_reply(ws, fcs))
                self._bg_tasks.add(task)
                task.add_done_callback(self._bg_tasks.discard)

        cancel_ev = data.get("toolCallCancellation")
        if isinstance(cancel_ev, dict):
            self.audio_io.flush_output()
            ids = cancel_ev.get("ids", [])
            if isinstance(ids, list):
                for cid in ids:
                    if isinstance(cid, str) and cid:
                        t = asyncio.create_task(self.dispatcher.cancel_call(cid))
                        self._bg_tasks.add(t)
                        t.add_done_callback(self._bg_tasks.discard)
        elif "toolCallCancellation" in data:
            self.audio_io.flush_output()

        if "error" in data:
            safe_err = redact_secrets(json.dumps(data["error"]), [self._api_key])
            self.health.set_error(safe_err, cls_name="ProviderError")
            if self._setup_complete_event is not None and not self._setup_complete_event.is_set():
                self._setup_error = safe_err
                self._setup_complete_event.set()
            print(json.dumps({"bridge": "gemini_live", "event": "error", "detail": safe_err}))

    async def run(self, goal: Optional[str] = None, enable_video: bool = True) -> None:
        import websockets

        frame_queue: asyncio.Queue[bytes] = asyncio.Queue(maxsize=1)
        tasks: list[asyncio.Task[Any]] = []
        self._stopped = False
        self.health.provider_state = "connecting"
        self.transcripts.start()

        async def local_video_reader() -> None:
            delay = 1.0
            while not self._stopped:
                last_tel: Dict[str, Any] = {}
                try:
                    local_ws_url = self.client.ws_live_url(frames=True, fps=self.fps, mode=self.mode)
                    async with websockets.connect(
                        local_ws_url,
                        additional_headers=self.client.ws_auth_headers(),
                        max_size=8 * 1024 * 1024,
                    ) as md_ws:
                        delay = 1.0
                        async for msg in md_ws:
                            if self._stopped:
                                break
                            if isinstance(msg, str):
                                try:
                                    tel = json.loads(msg)
                                except Exception:
                                    continue
                                if tel.get("type") == "telemetry":
                                    last_tel = tel
                                    self.health.video_last_epoch = tel.get("policy_epoch")
                                    self.health.video_privacy_healthy = bool(tel.get("privacy_healthy", True))
                                continue
                            if isinstance(msg, bytes):
                                # Safeguard (F-12, A-13): fail closed — never forward frames without
                                # current healthy telemetry or when stale / privacy-suppressed.
                                if (
                                    not last_tel
                                    or last_tel.get("stale")
                                    or not last_tel.get("privacy_healthy", True)
                                    or not last_tel.get("frame_available", True)
                                ):
                                    self.health.video_stale_rejected += 1
                                    continue
                                self.health.video_frames_accepted += 1
                                if frame_queue.full():
                                    try:
                                        frame_queue.get_nowait()
                                    except asyncio.QueueEmpty:
                                        pass
                                await frame_queue.put(msg)
                except asyncio.CancelledError:
                    break
                except Exception as exc:
                    self.health.reconnect_count += 1
                    safe_err = redact_secrets(str(exc), [self._api_key])
                    self.health.set_error(safe_err)
                    print(json.dumps({"bridge": "gemini_live", "event": "video_reconnect", "error": safe_err}))
                    try:
                        await asyncio.to_thread(self.client.refresh_session)
                    except Exception:
                        pass
                    await asyncio.sleep(delay)
                    delay = min(delay * 2.0, 10.0)

        async def report_health_loop() -> None:
            while not self._stopped:
                try:
                    await asyncio.to_thread(self.client.report_voice_health, self.health_snapshot())
                except Exception:
                    pass
                await asyncio.sleep(5.0)

        try:
            async with websockets.connect(
                self.ws_url,
                additional_headers=self.auth_headers(),
                max_size=8 * 1024 * 1024,
            ) as gem_ws:
                self._ws = gem_ws
                self._setup_complete_event = asyncio.Event()
                self._setup_error = None
                self._go_away_received = False
                self.health.provider_state = "awaiting_setup_complete"

                async def recv_loop() -> None:
                    try:
                        async for raw in gem_ws:
                            if self._stopped:
                                break
                            if isinstance(raw, (bytes, bytearray)):
                                continue
                            data: Dict[str, Any] = json.loads(raw)
                            await self._handle_server_message(gem_ws, data)
                    finally:
                        if (
                            self._setup_complete_event is not None
                            and not self._setup_complete_event.is_set()
                        ):
                            self._setup_complete_event.set()

                recv_task = asyncio.create_task(recv_loop())
                tasks.append(recv_task)
                await self._ws_send_json(gem_ws, self.build_setup_payload())

                # Real handshake gate: NEVER send goal, audio, or video before setupComplete.
                try:
                    await asyncio.wait_for(
                        self._setup_complete_event.wait(),
                        timeout=self.setup_timeout_secs,
                    )
                except asyncio.TimeoutError as exc:
                    self.health.provider_state = "error"
                    raise RuntimeError(
                        f"Gemini Live handshake timed out after {self.setup_timeout_secs:.1f}s waiting for setupComplete"
                    ) from exc
                if self._setup_error:
                    self.health.provider_state = "error"
                    raise RuntimeError(f"Gemini Live setup rejected: {self._setup_error}")
                if not self.health.provider_ready:
                    self.health.provider_state = "error"
                    raise RuntimeError("Gemini Live connection closed before setupComplete")

                if goal and goal.strip():
                    self.transcripts.enqueue("user", goal.strip(), intent="goal")
                    await self._ws_send_json(
                        gem_ws,
                        {
                            "clientContent": {
                                "turns": [{"role": "user", "parts": [{"text": goal.strip()}]}],
                                "turnComplete": True,
                            }
                        },
                    )

                async def pump_audio() -> None:
                    while not self._stopped:
                        chunk = await self.audio_io.read_input_chunk()
                        if chunk is None:
                            if self._stopped:
                                break
                            await asyncio.sleep(0.02)
                            continue
                        if chunk:
                            await self._ws_send_json(
                                gem_ws,
                                {
                                    "realtimeInput": {
                                        "audio": {
                                            "mimeType": "audio/pcm;rate=16000",
                                            "data": base64.b64encode(chunk).decode("ascii"),
                                        }
                                    }
                                },
                            )

                async def pump_video() -> None:
                    while not self._stopped:
                        msg = await frame_queue.get()
                        await self._ws_send_json(
                            gem_ws,
                            {
                                "realtimeInput": {
                                    "video": {
                                        "mimeType": "image/jpeg",
                                        "data": base64.b64encode(msg).decode("ascii"),
                                    }
                                }
                            },
                        )

                tasks.append(asyncio.create_task(pump_audio()))
                tasks.append(asyncio.create_task(report_health_loop()))
                if enable_video:
                    tasks.append(asyncio.create_task(local_video_reader()))
                    tasks.append(asyncio.create_task(pump_video()))

                done, pending = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
                for p in pending:
                    p.cancel()
                for d in done:
                    exc = d.exception()
                    if exc is not None and not isinstance(exc, asyncio.CancelledError):
                        raise exc
        finally:
            self._stopped = True
            self._ws = None
            self.health.provider_state = "closed"
            self.health.provider_ready = False
            for t in tasks:
                if not t.done():
                    t.cancel()
            if self._bg_tasks:
                await asyncio.gather(*list(self._bg_tasks), return_exceptions=True)
            await self.dispatcher.close()
            await self.transcripts.flush_and_close()
            await self.audio_io.close()
            try:
                await asyncio.to_thread(self.client.report_voice_health, self.health_snapshot())
            except Exception:
                pass


async def run_gemini_live(goal: str, fps: int = 4, mode: str = "delta") -> None:
    api_key = os.environ.get("GEMINI_API_KEY", "").strip()
    if not api_key:
        raise RuntimeError("Set GEMINI_API_KEY to use the Gemini Live bridge.")
    model = os.environ.get("GEMINI_LIVE_MODEL", DEFAULT_GEMINI_LIVE_MODEL)
    bridge = GeminiLiveBridge(api_key=api_key, model=model, fps=fps, mode=mode)
    await bridge.run(goal=goal, enable_video=True)


if __name__ == "__main__":
    task_goal = " ".join(sys.argv[1:]) or "Watch the live desktop and converse with me."
    asyncio.run(run_gemini_live(task_goal))
