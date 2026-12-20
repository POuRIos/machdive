"""Live binary WebSocket bridge: MachDive /ws/live?frames=1 -> Google Gemini Live API."""

from __future__ import annotations

import asyncio
import base64
import json
import os
import sys
from pathlib import Path
from typing import Any, Dict

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "python"))
from machdive import MachDiveClient  # noqa: E402

GEMINI_LIVE_WS = (
    "wss://generativelanguage.googleapis.com/ws/"
    "google.ai.generativelanguage.v1beta.GenerativeService.BidiGenerateContent"
)


async def run_gemini_live(goal: str, fps: int = 12, mode: str = "delta") -> None:
    import websockets

    api_key = os.environ.get("GEMINI_API_KEY")
    if not api_key:
        raise RuntimeError("Set GEMINI_API_KEY to use Gemini Live bridge.")

    client = MachDiveClient()
    local_ws_url = client.ws_live_url(frames=True, fps=fps, mode=mode)
    remote_uri = f"{GEMINI_LIVE_WS}?key={api_key}"

    async with websockets.connect(remote_uri, max_size=8 * 1024 * 1024) as gem_ws, \
               websockets.connect(local_ws_url, max_size=8 * 1024 * 1024) as md_ws:
        await gem_ws.send(json.dumps({
            "setup": {
                "model": "models/gemini-2.5-flash-native-audio-preview",
                "generationConfig": {"responseModalities": ["TEXT"]},
                "systemInstruction": {
                    "parts": [{
                        "text": (
                            "You are receiving a true live binary video stream from MachDive HyperLive. "
                            "Reply with concise JSON machdive_act or machdive_reflex commands."
                        )
                    }]
                },
            }
        }))
        await gem_ws.send(json.dumps({
            "clientContent": {
                "turns": [{"role": "user", "parts": [{"text": goal}]}],
                "turnComplete": True,
            }
        }))

        async def pump_live_video() -> None:
            async for msg in md_ws:
                if isinstance(msg, bytes):
                    await gem_ws.send(json.dumps({
                        "realtimeInput": {
                            "mediaChunks": [{
                                "mimeType": "image/jpeg",
                                "data": base64.b64encode(msg).decode("ascii"),
                            }]
                        }
                    }))

        async def recv_loop() -> None:
            async for raw in gem_ws:
                data: Dict[str, Any] = json.loads(raw)
                print(json.dumps(data))

        await asyncio.gather(pump_live_video(), recv_loop())


if __name__ == "__main__":
    task_goal = " ".join(sys.argv[1:]) or "Watch the live desktop and report changes."
    asyncio.run(run_gemini_live(task_goal))
