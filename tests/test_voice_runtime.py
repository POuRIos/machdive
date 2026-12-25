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

    def test_tts_sapi_uses_stdin_never_interpolates_quotes_or_commands(self) -> None:
        from unittest.mock import MagicMock, patch
        from machdive.voice import TTSBackend

        payload = "x'; Start-Process calc; \u2018\u2019\u201A\u201B $(whoami) \"quoted\""
        fake_proc = MagicMock()
        fake_proc.poll.return_value = None
        fake_stdin = MagicMock()
        fake_proc.stdin = fake_stdin

        with patch("machdive.voice.shutil.which", return_value="powershell"), patch(
            "machdive.voice.subprocess.Popen", return_value=fake_proc
        ) as mock_popen:
            tts = TTSBackend(mode="sapi")
            ok = tts.speak(payload, async_play=True)
            self.assertTrue(ok)
            args, kwargs = mock_popen.call_args
            argv = args[0]
            self.assertIn("-EncodedCommand", argv)
            joined = " ".join(argv)
            # Untrusted payload MUST NEVER appear anywhere in command-line arguments!
            self.assertNotIn("Start-Process", joined)
            self.assertNotIn("whoami", joined)
            self.assertNotIn("quoted", joined)
            # Payload MUST be delivered strictly via UTF-8 stdin bytes.
            fake_stdin.write.assert_called_once_with(payload.encode("utf-8"))
            fake_stdin.close.assert_called_once()


if __name__ == "__main__":
    unittest.main()
