"""Local-first real-time voice & typed interaction companion for MachDive v3.2.0.

Both typed and spoken turns go through the exact same `MachDiveClient.interact()` session,
preserving unified task context, RBAC permissions, out-of-band human approvals,
fail-closed privacy redaction, strict audit WAL, and instant barge-in safety controls.
"""

from __future__ import annotations

import base64
import shutil
import subprocess
import tempfile
import threading
from pathlib import Path
from typing import Any, Callable, Dict, Optional

from .client import MachDiveClient

# Fixed PowerShell script passed via -EncodedCommand; untrusted speech text is fed strictly
# over UTF-8 stdin so quotes, smart quotes, semicolons, and subexpressions can never execute.
_PS_SPEAK_SCRIPT = (
    "[Console]::InputEncoding = [System.Text.Encoding]::UTF8; "
    "$t = [Console]::In.ReadToEnd(); "
    "if ($t) { Add-Type -AssemblyName System.Speech; "
    "$s = New-Object System.Speech.Synthesis.SpeechSynthesizer; "
    "$s.Speak($t) }"
)
_PS_SPEAK_ENCODED = base64.b64encode(_PS_SPEAK_SCRIPT.encode("utf-16le")).decode("ascii")


class TTSBackend:
    """Barge-in-capable speech synthesizer (Windows SAPI, callback, or off)."""

    def __init__(self, mode: str = "auto", on_speak: Optional[Callable[[str], None]] = None) -> None:
        self.mode = mode
        self._on_speak = on_speak
        self._proc: Optional[subprocess.Popen[bytes]] = None
        self._lock = threading.Lock()
        self.available = mode == "callback" or (mode in ("auto", "sapi") and shutil.which("powershell") is not None)

    def speak(self, text: str, async_play: bool = True) -> bool:
        clean = (text or "").strip()
        if not clean or self.mode == "off":
            return False
        self.stop()
        if self._on_speak is not None:
            self._on_speak(clean)
            return True
        if not self.available:
            return False
        creation = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        with self._lock:
            proc = subprocess.Popen(
                ["powershell", "-NoProfile", "-NonInteractive", "-EncodedCommand", _PS_SPEAK_ENCODED],
                stdin=subprocess.PIPE,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                creationflags=creation,
            )
            self._proc = proc
        if proc.stdin is not None:
            try:
                proc.stdin.write(clean.encode("utf-8"))
                proc.stdin.flush()
            except OSError:
                pass
            finally:
                try:
                    proc.stdin.close()
                except OSError:
                    pass
        if not async_play and proc is not None:
            proc.wait(timeout=30)
        return True

    def stop(self) -> None:
        with self._lock:
            if self._proc is not None and self._proc.poll() is None:
                try:
                    self._proc.terminate()
                except OSError:
                    pass
            self._proc = None


class STTBackend:
    """Local speech-to-text adapter powered by `openai-whisper` when installed."""

    def __init__(self, mode: str = "auto", model_name: str = "base") -> None:
        self.mode = mode
        self.model_name = model_name
        self._model: Any = None
        self.available = False
        if mode in ("auto", "whisper"):
            try:
                import whisper  # type: ignore # noqa: F401
                self.available = True
            except Exception:
                self.available = False

    def transcribe_wav(self, wav_path: str | Path) -> str:
        if not self.available:
            raise RuntimeError("Local Whisper STT is not installed. Use typed input or Cockpit browser mic.")
        if self._model is None:
            import whisper  # type: ignore

            self._model = whisper.load_model(self.model_name)
        result = self._model.transcribe(str(wav_path), fp16=False)
        return str(result.get("text", "")).strip()

    def record_and_transcribe(self, seconds: float = 4.0, audio_device: str = "default") -> str:
        ffmpeg = shutil.which("ffmpeg")
        if not ffmpeg:
            raise RuntimeError("FFmpeg is required for local microphone recording.")
        with tempfile.TemporaryDirectory() as td:
            wav = Path(td) / "utterance.wav"
            cmd = [
                ffmpeg,
                "-y",
                "-f",
                "dshow",
                "-i",
                f"audio={audio_device}",
                "-t",
                str(max(1.0, min(15.0, seconds))),
                "-ar",
                "16000",
                "-ac",
                "1",
                str(wav),
            ]
            subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True)
            return self.transcribe_wav(wav)


class LiveVoiceSession:
    """Unified dual-mode (voice + typed) session sharing one `MachDiveClient`."""

    def __init__(
        self,
        client: MachDiveClient,
        tts_mode: str = "auto",
        stt_mode: str = "auto",
        on_speak: Optional[Callable[[str], None]] = None,
    ) -> None:
        self.client = client
        self.tts = TTSBackend(mode=tts_mode, on_speak=on_speak)
        self.stt = STTBackend(mode=stt_mode)
        self.barge_ins = 0

    def interrupt(self) -> None:
        self.tts.stop()
        self.barge_ins += 1

    def send_typed(self, text: str, execute: bool = True, approval_token: Optional[str] = None) -> Dict[str, Any]:
        self.tts.stop()
        resp = self.client.interact(
            text=text,
            mode="typed",
            execute=execute,
            approval_token=approval_token,
        )
        if resp.get("voice_state") == "paused":
            self.interrupt()
        return resp

    def send_voice_text(
        self,
        transcript: str,
        execute: bool = True,
        approval_token: Optional[str] = None,
        speak_reply: bool = True,
    ) -> Dict[str, Any]:
        self.tts.stop()
        resp = self.client.interact(
            text=transcript,
            mode="voice",
            execute=execute,
            approval_token=approval_token,
        )
        if resp.get("voice_state") == "paused":
            self.interrupt()
        if speak_reply and resp.get("speak") and resp.get("reply_text"):
            self.tts.speak(str(resp["reply_text"]), async_play=True)
        return resp

    def send_voice_wav(self, wav_path: str | Path, execute: bool = True) -> Dict[str, Any]:
        transcript = self.stt.transcribe_wav(wav_path)
        if not transcript:
            return {"ok": False, "error": "Empty transcript from audio input"}
        return self.send_voice_text(transcript, execute=execute)

    def run_interactive_loop(self, audio_device: str = "default", record_seconds: float = 4.0) -> None:
        print("MachDive v3.2.0 Live Voice & Typed Session")
        print("Type any command and press Enter, type 'v' to speak via microphone, or 'q' to quit.")
        while True:
            try:
                raw = input("machdive> ").strip()
            except (EOFError, KeyboardInterrupt):
                self.interrupt()
                break
            if raw.lower() in ("q", "quit", "exit"):
                self.interrupt()
                break
            if raw.lower() == "v":
                try:
                    print(f"Listening ({record_seconds:.0f}s)...")
                    transcript = self.stt.record_and_transcribe(seconds=record_seconds, audio_device=audio_device)
                    print(f"[voice/user] {transcript}")
                    resp = self.send_voice_text(transcript, execute=True, speak_reply=True)
                    print(f"[voice/assistant] {resp.get('reply_text', '')}")
                except Exception as exc:
                    print(f"[voice/error] {exc}")
                continue
            if not raw:
                continue
            try:
                resp = self.send_typed(raw, execute=True)
                print(f"[typed/assistant] {resp.get('reply_text', '')}")
            except Exception as exc:
                print(f"[error] {exc}")
