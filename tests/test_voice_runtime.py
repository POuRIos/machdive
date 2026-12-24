"""Unit tests for MachDive v3.2.0 unified typed + voice runtime (headless-safe)."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path
from typing import Any, Dict, List, Optional

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "python"))

from machdive.voice import LiveVoiceSession  # noqa: E402


class _FakeClient:
    def __init__(self) -> None:
        self.calls: List[Dict[str, Any]] = []

    def interact(
        self,
        text: str,
        mode: str = "typed",
        execute: bool = True,
        observe_context: bool = True,
        approval_token: Optional[str] = None,
    ) -> Dict[str, Any]:
        self.calls.append({"text": text, "mode": mode, "execute": execute, "approval_token": approval_token})
        if text.lower() == "pause":
            return {
                "ok": True,
                "mode": mode,
                "intent": "emergency_pause",
                "reply_text": "Emergency pause engaged.",
                "speak": True,
                "voice_state": "paused",
                "requires_approval": False,
            }
        return {
            "ok": True,
            "mode": mode,
            "intent": "report_status",
            "reply_text": f"Echo via {mode}: {text}",
            "speak": True,
            "voice_state": "speaking",
            "requires_approval": False,
        }


class TestVoiceRuntime(unittest.TestCase):
    def test_typed_and_voice_share_same_client_and_barge_in(self) -> None:
        spoken: List[str] = []
        client = _FakeClient()
        sess = LiveVoiceSession(client=client, tts_mode="callback", stt_mode="off", on_speak=spoken.append)  # type: ignore[arg-type]

        r1 = sess.send_typed("status")
        self.assertTrue(r1["ok"])
        self.assertEqual(client.calls[0]["mode"], "typed")
        self.assertEqual(spoken, [])

        r2 = sess.send_voice_text("what is on my screen")
        self.assertTrue(r2["ok"])
        self.assertEqual(client.calls[1]["mode"], "voice")
        self.assertEqual(len(spoken), 1)
        self.assertIn("voice", spoken[0])

        r3 = sess.send_voice_text("pause")
        self.assertEqual(r3["voice_state"], "paused")
        self.assertGreaterEqual(sess.barge_ins, 1)

    def test_tts_off_does_not_invoke_callback(self) -> None:
        spoken: List[str] = []
        client = _FakeClient()
        sess = LiveVoiceSession(client=client, tts_mode="off", stt_mode="off", on_speak=spoken.append)  # type: ignore[arg-type]
        sess.send_voice_text("status")
        self.assertEqual(spoken, [])


if __name__ == "__main__":
    unittest.main()
