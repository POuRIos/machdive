"""Live binary WebSocket bridge: MachDive /ws/live?frames=1 -> OpenAI Realtime API.

Uses least-privilege `observer` role with Bearer header auth (never query-string tokens),
bounded latest-frame queue backpressure, and exponential-backoff reconnection.
"""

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

    client = MachDiveClient(role="observer")
    local_ws_url = client.ws_live_url(frames=True, fps=fps, mode=mode)
    headers = {"Authorization": f"Bearer {api_key}", "OpenAI-Beta": "realtime=v1"}
    frame_queue: asyncio.Queue[bytes] = asyncio.Queue(maxsize=1)

    async def local_reader() -> None:
        delay = 1.0
        while True:
            try:
                async with websockets.connect(
                    local_ws_url,
                    additional_headers=client.ws_auth_headers(),
                    max_size=8 * 1024 * 1024,
                ) as md_ws:
                    delay = 1.0
                    async for msg in md_ws:
                        if isinstance(msg, bytes):
                            if frame_queue.full():
                                try:
                                    frame_queue.get_nowait()
                                except asyncio.QueueEmpty:
                                    pass
                            await frame_queue.put(msg)
            except Exception as exc:
                print(json.dumps({"bridge": "openai", "event": "reconnect", "error": str(exc), "delay_s": delay}))
                await asyncio.sleep(delay)
                delay = min(delay * 2.0, 10.0)

    async with websockets.connect(OPENAI_REALTIME_WS, additional_headers=headers, max_size=8 * 1024 * 1024) as oai_ws:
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
            while True:
                msg = await frame_queue.get()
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

        await asyncio.gather(local_reader(), pump_live_video(), recv_loop())


if __name__ == "__main__":
    task_goal = " ".join(sys.argv[1:]) or "Watch the live desktop and describe changes."
    asyncio.run(run_openai_realtime(task_goal))
