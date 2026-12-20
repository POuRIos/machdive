"""Live binary WebSocket bridge: MachDive /ws/live?frames=1 -> OpenAI Realtime API."""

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

OPENAI_REALTIME_WS = "wss://api.openai.com/v1/realtime?model=gpt-realtime"


async def run_openai_realtime(goal: str, fps: int = 8, mode: str = "delta") -> None:
    import websockets

    api_key = os.environ.get("OPENAI_API_KEY")
    if not api_key:
        raise RuntimeError("Set OPENAI_API_KEY to use OpenAI Realtime bridge.")

    client = MachDiveClient()
    local_ws_url = client.ws_live_url(frames=True, fps=fps, mode=mode)
    headers = {"Authorization": f"Bearer {api_key}", "OpenAI-Beta": "realtime=v1"}

    async with websockets.connect(OPENAI_REALTIME_WS, additional_headers=headers, max_size=8 * 1024 * 1024) as oai_ws, \
               websockets.connect(local_ws_url, max_size=8 * 1024 * 1024) as md_ws:
        await oai_ws.send(json.dumps({
            "type": "session.update",
            "session": {
                "modalities": ["text"],
                "instructions": (
                    "You are receiving a live binary video stream from MachDive HyperLive. "
                    "Emit concise JSON actions for ReflexBus when acting on the screen."
                ),
            },
        }))
        await oai_ws.send(json.dumps({
            "type": "conversation.item.create",
            "item": {
                "type": "message",
                "role": "user",
                "content": [{"type": "input_text", "text": goal}],
            },
        }))
        await oai_ws.send(json.dumps({"type": "response.create"}))

        async def pump_live_video() -> None:
            async for msg in md_ws:
                if isinstance(msg, bytes):
                    b64 = base64.b64encode(msg).decode("ascii")
                    await oai_ws.send(json.dumps({
                        "type": "conversation.item.create",
                        "item": {
                            "type": "message",
                            "role": "user",
                            "content": [{
                                "type": "input_image",
                                "image_url": f"data:image/jpeg;base64,{b64}",
                            }],
                        },
                    }))

        async def recv_loop() -> None:
            async for raw in oai_ws:
                data: Dict[str, Any] = json.loads(raw)
                if data.get("type") in ("response.text.delta", "response.done", "error"):
                    print(json.dumps(data))

        await asyncio.gather(pump_live_video(), recv_loop())


if __name__ == "__main__":
    task_goal = " ".join(sys.argv[1:]) or "Watch the live desktop and describe changes."
    asyncio.run(run_openai_realtime(task_goal))
