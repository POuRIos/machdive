"""Google Gemini Live (`BidiGenerateContent`) bidirectional audio & vision bridge for MachDive v3.2.1.

Protocol summary:
- Endpoint: `wss://generativelanguage.googleapis.com/ws/google.ai.generativelanguage.v1beta.GenerativeService.BidiGenerateContent`
- Auth: `x-goog-api-key: <GEMINI_API_KEY>` WebSocket header (NEVER `?key=...` in the URL!)
  For browser clients, Sentinel Cockpit mints short-lived ephemeral tokens via
  `POST /voice/provider/ephemeral` and connects with the ephemeral token endpoint.
- Default model: `models/gemini-2.5-flash-native-audio-preview-12-2025`
- Audio & video streaming: `realtimeInput.audio` (`audio/pcm;rate=16000`) &
  `realtimeInput.video` (`image/jpeg`) — replacing deprecated `mediaChunks`.
- Output audio: `serverContent.modelTurn.parts[].inlineData` (`audio/pcm;rate=24000`)
- Barge-in: immediately flushes output audio on `serverContent.interrupted === true`
- Tool calls: `toolCall.functionCalls[]` -> MachDive `/voice/tool-call` ->
  `toolResponse.functionResponses[]` (`{ id, name, response }`)
- Unified history: syncs `inputTranscription` & `outputTranscription` via `POST /voice/turn`.
"""

from __future__ import annotations

import asyncio
import base64
import json
import os
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "python"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from machdive import MachDiveClient  # noqa: E402
from provider_common import (  # noqa: E402
    AudioBridgeIO,
    FFmpegAudioIO,
    dispatch_validated_tool_call,
    get_gemini_live_function_declarations,
    redact_secrets,
)

DEFAULT_GEMINI_LIVE_MODEL = "models/gemini-2.5-flash-native-audio-preview-12-2025"
GEMINI_LIVE_WS = (
    "wss://generativelanguage.googleapis.com/ws/"
    "google.ai.generativelanguage.v1beta.GenerativeService.BidiGenerateContent"
)


class GeminiLiveBridge:
    """Modern Gemini Live bidirectional native-audio & vision bridge with validated tools."""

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
    ) -> None:
        if not api_key or not api_key.strip():
            raise ValueError("GEMINI_API_KEY must be provided")
        self._api_key = api_key.strip()
        self.model = model.strip() or DEFAULT_GEMINI_LIVE_MODEL
        self.voice_name = voice_name.strip() or "Aoede"
        # NEVER append ?key=... to ws_url! Credentials travel strictly in request headers.
        self.ws_url = (ws_url or os.environ.get("GEMINI_LIVE_URL") or GEMINI_LIVE_WS).strip()
        self.client = client or MachDiveClient(role="operator")
        self.audio_io = audio_io or FFmpegAudioIO(input_rate=16000, chunk_bytes=3200)
        self.fps = max(1, min(10, fps))
        self.mode = mode
        self._ws: Any = None
        self._stopped = False

    def auth_headers(self) -> Dict[str, str]:
        return {"x-goog-api-key": self._api_key}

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
                                "You are MachDive Sentinel Live, a real-time desktop voice assistant. "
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

    def _safe_record_turn(self, speaker: str, text: str, intent: Optional[str] = None) -> None:
        if not text or not text.strip():
            return
        try:
            self.client.record_voice_turn(speaker=speaker, text=text.strip(), mode="voice", intent=intent)
        except Exception:
            pass

    async def _handle_server_message(self, ws: Any, data: Dict[str, Any]) -> None:
        sc = data.get("serverContent")
        if isinstance(sc, dict):
            if sc.get("interrupted"):
                self.audio_io.flush_output()
            in_tr = sc.get("inputTranscription")
            if isinstance(in_tr, dict) and in_tr.get("text"):
                self._safe_record_turn("user", str(in_tr["text"]), intent="provider_transcription")
            out_tr = sc.get("outputTranscription")
            if isinstance(out_tr, dict) and out_tr.get("text"):
                self._safe_record_turn("assistant", str(out_tr["text"]), intent="provider_reply")
            model_turn = sc.get("modelTurn")
            if isinstance(model_turn, dict):
                for part in model_turn.get("parts", []):
                    inline = part.get("inlineData")
                    if isinstance(inline, dict) and inline.get("data"):
                        mime = str(inline.get("mimeType", "")).lower()
                        if mime.startswith("audio/"):
                            await self.audio_io.write_output_chunk(base64.b64decode(inline["data"]))

        tool_call = data.get("toolCall")
        if isinstance(tool_call, dict):
            responses: List[Dict[str, Any]] = []
            for fc in tool_call.get("functionCalls", []):
                call_id = str(fc.get("id", ""))
                name = str(fc.get("name", ""))
                args = fc.get("args", {})
                result = dispatch_validated_tool_call(
                    self.client,
                    name,
                    args if isinstance(args, dict) else {},
                )
                responses.append(
                    {
                        "id": call_id,
                        "name": name,
                        "response": result,
                    }
                )
            if responses:
                await ws.send(json.dumps({"toolResponse": {"functionResponses": responses}}))

        if "toolCallCancellation" in data:
            self.audio_io.flush_output()

        if "error" in data:
            safe_err = redact_secrets(json.dumps(data["error"]), [self._api_key])
            print(json.dumps({"bridge": "gemini_live", "event": "error", "detail": safe_err}))

    async def run(self, goal: Optional[str] = None, enable_video: bool = True) -> None:
        import websockets

        frame_queue: asyncio.Queue[bytes] = asyncio.Queue(maxsize=1)
        tasks: list[asyncio.Task[Any]] = []
        self._stopped = False

        async def local_video_reader() -> None:
            delay = 1.0
            local_ws_url = self.client.ws_live_url(frames=True, fps=self.fps, mode=self.mode)
            while not self._stopped:
                try:
                    async with websockets.connect(
                        local_ws_url,
                        additional_headers=self.client.ws_auth_headers(),
                        max_size=8 * 1024 * 1024,
                    ) as md_ws:
                        delay = 1.0
                        async for msg in md_ws:
                            if self._stopped:
                                break
                            if isinstance(msg, bytes):
                                if frame_queue.full():
                                    try:
                                        frame_queue.get_nowait()
                                    except asyncio.QueueEmpty:
                                        pass
                                await frame_queue.put(msg)
                except asyncio.CancelledError:
                    break
                except Exception as exc:
                    safe_err = redact_secrets(str(exc), [self._api_key])
                    print(json.dumps({"bridge": "gemini_live", "event": "video_reconnect", "error": safe_err}))
                    await asyncio.sleep(delay)
                    delay = min(delay * 2.0, 10.0)

        try:
            async with websockets.connect(
                self.ws_url,
                additional_headers=self.auth_headers(),
                max_size=8 * 1024 * 1024,
            ) as gem_ws:
                self._ws = gem_ws
                await gem_ws.send(json.dumps(self.build_setup_payload()))

                if goal and goal.strip():
                    self._safe_record_turn("user", goal.strip(), intent="goal")
                    await gem_ws.send(
                        json.dumps(
                            {
                                "clientContent": {
                                    "turns": [{"role": "user", "parts": [{"text": goal.strip()}]}],
                                    "turnComplete": True,
                                }
                            }
                        )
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
                            await gem_ws.send(
                                json.dumps(
                                    {
                                        "realtimeInput": {
                                            "audio": {
                                                "mimeType": "audio/pcm;rate=16000",
                                                "data": base64.b64encode(chunk).decode("ascii"),
                                            }
                                        }
                                    }
                                )
                            )

                async def pump_video() -> None:
                    while not self._stopped:
                        msg = await frame_queue.get()
                        await gem_ws.send(
                            json.dumps(
                                {
                                    "realtimeInput": {
                                        "video": {
                                            "mimeType": "image/jpeg",
                                            "data": base64.b64encode(msg).decode("ascii"),
                                        }
                                    }
                                }
                            )
                        )

                async def recv_loop() -> None:
                    async for raw in gem_ws:
                        if self._stopped:
                            break
                        if isinstance(raw, (bytes, bytearray)):
                            continue
                        data: Dict[str, Any] = json.loads(raw)
                        await self._handle_server_message(gem_ws, data)

                tasks.append(asyncio.create_task(pump_audio()))
                tasks.append(asyncio.create_task(recv_loop()))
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
            for t in tasks:
                if not t.done():
                    t.cancel()
            await self.audio_io.close()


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
