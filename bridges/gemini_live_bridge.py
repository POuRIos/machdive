"""Live multimodal WebSocket bridge connecting MachDive FoveaStream to Google Gemini Live API."""

from __future__ import annotations

import asyncio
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


async def run_gemini_live(goal: str, fps: float = 4.0) -> None:
    import websockets

    api_key = os.environ.get("GEMINI_API_KEY")
    if not api_key:
        raise RuntimeError("Set GEMINI_API_KEY to use Gemini Live bridge.")

    client = MachDiveClient()
    client.ensure_running()
    uri = f"{GEMINI_LIVE_WS}?key={api_key}"

    async with websockets.connect(uri, max_size=8 * 1024 * 1024) as ws:
        setup = {
            "setup": {
                "model": "models/gemini-2.5-flash-native-audio-preview",
                "generationConfig": {"responseModalities": ["TEXT"]},
                "systemInstruction": {
                    "parts": [
                        {
                            "text": (
                                "You are controlling a live desktop via MachDive. "
                                "You receive live foveal video frames. Reply with JSON tool calls "
                                "for machdive_act steps when ready."
                            )
                        }
                    ]
                },
            }
        }
        await ws.send(json.dumps(setup))
        await ws.send(
            json.dumps(
                {
                    "clientContent": {
                        "turns": [{"role": "user", "parts": [{"text": goal}]}],
                        "turnComplete": True,
                    }
                }
            )
        )

        async def stream_frames() -> None:
            interval = 1.0 / max(1.0, min(10.0, fps))
            while True:
                obs = client.observe(mode="foveal", scale=0.45, quality=72)
                b64 = obs.get("image_base64")
                if b64:
                    await ws.send(
                        json.dumps(
                            {
                                "realtimeInput": {
                                    "mediaChunks": [
                                        {"mimeType": "image/jpeg", "data": b64}
                                    ]
                                }
                            }
                        )
                    )
                await asyncio.sleep(interval)

        async def recv_loop() -> None:
            async for raw in ws:
                msg: Dict[str, Any] = json.loads(raw)
                print(json.dumps(msg, indent=2))

        await asyncio.gather(stream_frames(), recv_loop())


if __name__ == "__main__":
    task_goal = " ".join(sys.argv[1:]) or "Observe the desktop and summarize what is open."
    asyncio.run(run_gemini_live(task_goal))
