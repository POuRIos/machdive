"""OpenAI Realtime GA bidirectional audio & live-vision bridge for MachDive v3.2.5.

Protocol summary (GA — no legacy `OpenAI-Beta` header):
- Endpoint: `wss://api.openai.com/v1/realtime?model=gpt-realtime`
- Auth: `Authorization: Bearer <OPENAI_API_KEY>` header (never in URL query string or logs)
- Session config: `session.type = "realtime"` with nested `audio.input` / `audio.output`
- Bidirectional audio: `input_audio_buffer.append` & `response.output_audio.delta` (PCM16 24 kHz)
- Barge-in: immediately flushes speaker playback on `input_audio_buffer.speech_started`
- Non-blocking tool calls: `AsyncToolDispatcher` (dedup via `call_id`, bounded concurrency, deadline)
- Non-blocking transcript persistence: `AsyncTranscriptWriter` with redacted error telemetry
- Stream staleness safeguard: rejects stale / privacy-suppressed `/ws/live` binary frames
"""

from __future__ import annotations

import asyncio
import base64
import json
import os
import sys
from pathlib import Path
from typing import Any, Dict, Optional

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "python"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from machdive import MachDiveClient  # noqa: E402
from provider_common import (  # noqa: E402
    AsyncToolDispatcher,
    AsyncTranscriptWriter,
    AudioBridgeIO,
    BridgeHealth,
    FFmpegAudioIO,
    get_openai_realtime_tools,
    redact_secrets,
    validate_bridge_ws_url,
)

DEFAULT_OPENAI_REALTIME_MODEL = "gpt-realtime"
DEFAULT_OPENAI_REALTIME_BASE = "wss://api.openai.com/v1/realtime"


class OpenAIRealtimeBridge:
    """Modern GA OpenAI Realtime bridge with real speaker playback and non-blocking tools."""

    def __init__(
        self,
        api_key: str,
        model: str = DEFAULT_OPENAI_REALTIME_MODEL,
        voice: str = "alloy",
        ws_url: Optional[str] = None,
        client: Optional[MachDiveClient] = None,
        audio_io: Optional[AudioBridgeIO] = None,
        fps: int = 4,
        mode: str = "delta",
        transcript_policy: str = "best_effort",
        allow_insecure_localhost: bool = False,
    ) -> None:
        if not api_key or not api_key.strip():
            raise ValueError("OPENAI_API_KEY must be provided")
        self._api_key = api_key.strip()
        self.model = model.strip() if model else ""
        if not self.model:
            raise ValueError("OpenAI Realtime model name must be non-empty")
        self.voice = voice.strip() if voice else ""
        if not self.voice:
            raise ValueError("OpenAI Realtime voice name must be non-empty")
        base = (ws_url or os.environ.get("OPENAI_REALTIME_URL") or DEFAULT_OPENAI_REALTIME_BASE).strip()
        if "model=" not in base and "api.openai.com" in base:
            sep = "&" if "?" in base else "?"
            candidate_url = f"{base}{sep}model={self.model}"
        else:
            candidate_url = base
        self.ws_url = validate_bridge_ws_url(
            candidate_url,
            allowed_hosts=("api.openai.com",),
            allow_insecure_localhost=allow_insecure_localhost,
        )
        self.client = client or MachDiveClient(role="operator")
        self.audio_io = audio_io or FFmpegAudioIO(input_rate=24000, output_rate=24000)
        self.fps = max(1, min(10, fps))
        self.mode = mode
        self.health = BridgeHealth(provider="openai_realtime_ga", secrets=(self._api_key,))
        self.dispatcher = AsyncToolDispatcher(self.client, self.health)
        self.transcripts = AsyncTranscriptWriter(self.client, self.health, policy=transcript_policy)
        self._ws: Any = None
        self._ws_send_lock = asyncio.Lock()
        self._bg_tasks: set[asyncio.Task[Any]] = set()
        self._stopped = False

    def health_snapshot(self) -> Dict[str, Any]:
        return self.health.snapshot(self.audio_io.health())

    def build_session_update(self, instructions: Optional[str] = None) -> Dict[str, Any]:
        return {
            "type": "session.update",
            "session": {
                "type": "realtime",
                "model": self.model,
                "instructions": instructions
                or (
                    "You are MachDive Sentinel Velocity, a concise real-time desktop voice assistant. "
                    "Use the provided MachDive tools to observe and interact with the desktop. "
                    "Never attempt to bypass human approvals or safety controls."
                ),
                "audio": {
                    "input": {
                        "format": {"type": "audio/pcm", "rate": 24000},
                        "transcription": {"model": "gpt-4o-transcribe"},
                        "turn_detection": {
                            "type": "server_vad",
                            "create_response": True,
                            "interrupt_response": True,
                        },
                    },
                    "output": {
                        "format": {"type": "audio/pcm", "rate": 24000},
                        "voice": self.voice,
                    },
                },
                "tools": get_openai_realtime_tools(),
            },
        }

    def auth_headers(self) -> Dict[str, str]:
        # GA protocol: NO `OpenAI-Beta` header!
        return {"Authorization": f"Bearer {self._api_key}"}

    async def _ws_send_json(self, ws: Any, payload: Dict[str, Any]) -> None:
        raw = json.dumps(payload)
        async with self._ws_send_lock:
            await ws.send(raw)

    async def interrupt(self) -> None:
        """Immediately flushes local audio output and cancels active model generation."""
        self.audio_io.flush_output()
        if self._ws is not None:
            await self._ws_send_json(self._ws, {"type": "response.cancel"})

    async def _dispatch_and_reply(self, ws: Any, call_id: str, name: str, raw_args: Any) -> None:
        try:
            parsed_args = json.loads(raw_args) if isinstance(raw_args, str) else raw_args
        except Exception as exc:
            result: Dict[str, Any] = {
                "ok": False,
                "error": f"Invalid tool arguments JSON: {exc}",
                "error_class": "JSONDecodeError",
            }
        else:
            result = await self.dispatcher.dispatch(name, parsed_args, call_id=call_id)
        try:
            await self._ws_send_json(
                ws,
                {
                    "type": "conversation.item.create",
                    "item": {
                        "type": "function_call_output",
                        "call_id": call_id,
                        "output": json.dumps(result),
                    },
                },
            )
            await self._ws_send_json(ws, {"type": "response.create"})
        except Exception as exc:
            self.health.set_error(exc)

    async def _handle_server_event(self, ws: Any, data: Dict[str, Any]) -> None:
        ev_type = str(data.get("type", ""))
        if ev_type in ("session.created", "session.updated"):
            self.health.provider_ready = True
            self.health.provider_state = "ready"
        elif ev_type == "response.output_audio.delta":
            delta_b64 = data.get("delta")
            if isinstance(delta_b64, str) and delta_b64:
                await self.audio_io.write_output_chunk(base64.b64decode(delta_b64), sample_rate=24000)
        elif ev_type == "input_audio_buffer.speech_started":
            self.audio_io.flush_output()
        elif ev_type == "conversation.item.input_audio_transcription.completed":
            transcript = str(data.get("transcript", "")).strip()
            self.transcripts.enqueue("user", transcript, intent="provider_transcription")
        elif ev_type in ("response.output_audio_transcript.done", "response.output_text.done"):
            text = str(data.get("transcript") or data.get("text") or "").strip()
            self.transcripts.enqueue("assistant", text, intent="provider_reply")
        elif ev_type == "response.function_call_arguments.done":
            call_id = str(data.get("call_id", ""))
            name = str(data.get("name", ""))
            raw_args = data.get("arguments", "{}")
            # Run tool dispatch asynchronously so audio/video/barge-in pumps never block (F-03).
            task = asyncio.create_task(self._dispatch_and_reply(ws, call_id, name, raw_args))
            self._bg_tasks.add(task)
            task.add_done_callback(self._bg_tasks.discard)
        elif ev_type == "error":
            err_text = redact_secrets(json.dumps(data.get("error", data)), [self._api_key])
            self.health.set_error(err_text, cls_name="ProviderError")
            print(json.dumps({"bridge": "openai_ga", "event": "error", "detail": err_text}))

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
                    print(json.dumps({"bridge": "openai_ga", "event": "video_reconnect", "error": safe_err}))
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
            ) as oai_ws:
                self._ws = oai_ws
                self.health.provider_state = "connected"
                await self._ws_send_json(oai_ws, self.build_session_update())

                if goal and goal.strip():
                    self.transcripts.enqueue("user", goal.strip(), intent="goal")
                    await self._ws_send_json(
                        oai_ws,
                        {
                            "type": "conversation.item.create",
                            "item": {
                                "type": "message",
                                "role": "user",
                                "content": [{"type": "input_text", "text": goal.strip()}],
                            },
                        },
                    )
                    await self._ws_send_json(oai_ws, {"type": "response.create"})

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
                                oai_ws,
                                {
                                    "type": "input_audio_buffer.append",
                                    "audio": base64.b64encode(chunk).decode("ascii"),
                                },
                            )

                async def pump_video() -> None:
                    while not self._stopped:
                        msg = await frame_queue.get()
                        b64 = base64.b64encode(msg).decode("ascii")
                        await self._ws_send_json(
                            oai_ws,
                            {
                                "type": "conversation.item.create",
                                "item": {
                                    "type": "message",
                                    "role": "user",
                                    "content": [
                                        {
                                            "type": "input_image",
                                            "image_url": f"data:image/jpeg;base64,{b64}",
                                        }
                                    ],
                                },
                            },
                        )

                async def recv_loop() -> None:
                    async for raw in oai_ws:
                        if self._stopped:
                            break
                        if isinstance(raw, (bytes, bytearray)):
                            continue
                        data: Dict[str, Any] = json.loads(raw)
                        await self._handle_server_event(oai_ws, data)

                tasks.append(asyncio.create_task(pump_audio()))
                tasks.append(asyncio.create_task(recv_loop()))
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


async def run_openai_realtime(goal: str, fps: int = 4, mode: str = "delta") -> None:
    api_key = os.environ.get("OPENAI_API_KEY", "").strip()
    if not api_key:
        raise RuntimeError("Set OPENAI_API_KEY to use the OpenAI Realtime GA bridge.")
    model = os.environ.get("OPENAI_REALTIME_MODEL", DEFAULT_OPENAI_REALTIME_MODEL)
    bridge = OpenAIRealtimeBridge(api_key=api_key, model=model, fps=fps, mode=mode)
    await bridge.run(goal=goal, enable_video=True)


if __name__ == "__main__":
    task_goal = " ".join(sys.argv[1:]) or "Watch the live desktop and converse with me."
    asyncio.run(run_openai_realtime(task_goal))
