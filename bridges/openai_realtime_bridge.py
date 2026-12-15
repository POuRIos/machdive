"""Live multimodal WebSocket bridge connecting MachDive FoveaStream to OpenAI Realtime API."""

from __future__ import annotations

import asyncio
import json
import os
import sys
from pathlib import Path
from typing import Any, Dict

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "python"))
from machdive import MachDiveClient  # noqa: E402

OPENAI_REALTIME_WS = "wss://api.openai.com/v1/realtime?model=gpt-realtime"


async def run_openai_realtime(goal: str, fps: float = 3.0) -> None:
    import websockets

    api_key = os.environ.get("OPENAI_API_KEY")
    if not api_key:
        raise RuntimeError("Set OPENAI_API_KEY to use OpenAI Realtime bridge.")

    client = MachDiveClient()
    client.ensure_running()
    headers = {
        "Authorization": f"Bearer {api_key}",
        "OpenAI-Beta": "realtime=v1",
    }

    async with websockets.connect(OPENAI_REALTIME_WS, additional_headers=headers, max_size=8 * 1024 * 1024) as ws:
        await ws.send(
            json.dumps(
                {
                    "type": "session.update",
                    "session": {
                        "modalities": ["text"],
                        "instructions": (
                            "You are operating a live desktop through MachDive's FoveaStream & ReflexBus. "
                            "Emit concise JSON actions when acting on UI elements."
                        ),
                    },
                }
            )
        )
        await ws.send(
            json.dumps(
                {
                    "type": "conversation.item.create",
                    "item": {
                        "type": "message",
                        "role": "user",
                        "content": [{"type": "input_text", "text": goal}],
                    },
                }
            )
        )
        await ws.send(json.dumps({"type": "response.create"}))

        async def stream_frames() -> None:
            interval = 1.0 / max(1.0, min(8.0, fps))
            while True:
                obs = client.observe(mode="foveal", scale=0.45, quality=72)
                b64 = obs.get("image_base64")
                if b64:
                    await ws.send(
                        json.dumps(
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
                            }
                        )
                    )
                await asyncio.sleep(interval)

        async def recv_loop() -> None:
            async for raw in ws:
                msg: Dict[str, Any] = json.loads(raw)
                if msg.get("type") in ("response.text.delta", "response.done", "error"):
                    print(json.dumps(msg))

        await asyncio.gather(stream_frames(), recv_loop())


if __name__ == "__main__":
    task_goal = " ".join(sys.argv[1:]) or "Observe the desktop and describe the active window."
    asyncio.run(run_openai_realtime(task_goal))
