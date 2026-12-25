"""Shared tool schemas, secret redaction, and bidirectional PCM16 audio I/O for MachDive v3.2.1 voice bridges.

Both OpenAI Realtime GA and Google Gemini Live bridges route every provider-generated
tool call through MachDive's authenticated `POST /voice/tool-call` endpoint so model
arguments can NEVER bypass RBAC, SafetyGuard, out-of-band human approval, or WAL strict audit.
"""

from __future__ import annotations

import asyncio
import shutil
import subprocess
from typing import Any, Callable, Dict, Iterable, List, Optional

from machdive import MachDiveClient

VOICE_TOOL_SPECS: List[Dict[str, Any]] = [
    {
        "name": "machdive_status",
        "description": "Inspect MachDive daemon posture, capture state, privacy health, and WAL strict-audit status.",
        "parameters": {"type": "object", "properties": {}},
    },
    {
        "name": "machdive_windows",
        "description": "List visible redacted desktop windows and optionally accessibility elements.",
        "parameters": {
            "type": "object",
            "properties": {
                "include_elements": {"type": "boolean"},
                "app_filter": {"type": "string"},
            },
        },
    },
    {
        "name": "machdive_observe",
        "description": "Inspect current live desktop telemetry and motion metadata.",
        "parameters": {
            "type": "object",
            "properties": {
                "mode": {
                    "type": "string",
                    "enum": ["telemetry_only", "delta_patch", "foveal"],
                },
                "include_elements": {"type": "boolean"},
                "app_filter": {"type": "string"},
            },
        },
    },
    {
        "name": "machdive_events",
        "description": "Read recent optical desktop events without encoding screenshots.",
        "parameters": {
            "type": "object",
            "properties": {
                "since_id": {"type": "integer"},
                "limit": {"type": "integer"},
            },
        },
    },
    {
        "name": "machdive_audit",
        "description": "Read recent security audit log entries and WAL sink health.",
        "parameters": {
            "type": "object",
            "properties": {
                "since_id": {"type": "integer"},
                "limit": {"type": "integer"},
            },
        },
    },
    {
        "name": "machdive_watch",
        "description": "Wait for UI motion to settle or start on the live video stream.",
        "parameters": {
            "type": "object",
            "properties": {
                "event": {"type": "string", "enum": ["settle", "motion", "region_change"]},
                "timeout_ms": {"type": "integer"},
                "quiet_ms": {"type": "integer"},
            },
        },
    },
    {
        "name": "machdive_hud",
        "description": "Toggle or clear the transparent click-through MachHUD overlay.",
        "parameters": {
            "type": "object",
            "properties": {"action": {"type": "string", "enum": ["on", "off", "clear", "status"]}},
            "required": ["action"],
        },
    },
    {
        "name": "machdive_safety",
        "description": "Check safety state, engage emergency pause, or append privacy blocklist entries.",
        "parameters": {
            "type": "object",
            "properties": {
                "action": {"type": "string", "enum": ["status", "pause", "add_blocklist"]},
                "blocklist": {"type": "array", "items": {"type": "string"}},
            },
            "required": ["action"],
        },
    },
    {
        "name": "machdive_act",
        "description": (
            "Execute safe desktop pointer/window actions. Input-injecting (type/paste/press) and "
            "destructive steps automatically route to out-of-band human approval."
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "steps": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {"op": {"type": "string"}},
                        "required": ["op"],
                    },
                }
            },
            "required": ["steps"],
        },
    },
    {
        "name": "machdive_interact",
        "description": "Run a unified voice-mode conversational command through MachDive.",
        "parameters": {
            "type": "object",
            "properties": {
                "text": {"type": "string"},
                "execute": {"type": "boolean"},
            },
            "required": ["text"],
        },
    },
]


def get_openai_realtime_tools() -> List[Dict[str, Any]]:
    """Returns OpenAI Realtime GA function tool definitions (zero allow_destructive)."""
    return [
        {
            "type": "function",
            "name": spec["name"],
            "description": spec["description"],
            "parameters": spec["parameters"],
        }
        for spec in VOICE_TOOL_SPECS
    ]


def get_gemini_live_function_declarations() -> List[Dict[str, Any]]:
    """Returns Google Gemini Live functionDeclarations (zero allow_destructive)."""
    return [
        {
            "name": spec["name"],
            "description": spec["description"],
            "parameters": spec["parameters"],
        }
        for spec in VOICE_TOOL_SPECS
    ]


def redact_secrets(text: str, secrets: Iterable[Optional[str]]) -> str:
    out = text
    for sec in secrets:
        if sec and len(sec) >= 4:
            out = out.replace(sec, "[REDACTED]")
    return out


def dispatch_validated_tool_call(
    client: MachDiveClient,
    name: str,
    arguments: Dict[str, Any],
) -> Dict[str, Any]:
    """Routes a provider tool call through MachDive's server-validated `/voice/tool-call` endpoint."""
    safe_args = dict(arguments) if isinstance(arguments, dict) else {}
    safe_args.pop("allow_destructive", None)
    try:
        return client.voice_tool_call(name, safe_args)
    except Exception as exc:
        return {"ok": False, "error": str(exc)}


class AudioBridgeIO:
    """Abstract bidirectional PCM16 audio transport for voice bridges."""

    async def read_input_chunk(self) -> Optional[bytes]:
        return None

    async def write_output_chunk(self, pcm16: bytes) -> None:
        return None

    def flush_output(self) -> None:
        return None

    async def close(self) -> None:
        return None


class AsyncQueueAudioIO(AudioBridgeIO):
    """Deterministic in-memory PCM16 audio I/O for embedding and integration tests."""

    def __init__(self, on_flush: Optional[Callable[[], None]] = None) -> None:
        self.input_queue: asyncio.Queue[Optional[bytes]] = asyncio.Queue()
        self.output_chunks: List[bytes] = []
        self.flushes = 0
        self.closed = False
        self._on_flush = on_flush

    async def read_input_chunk(self) -> Optional[bytes]:
        if self.closed:
            return None
        return await self.input_queue.get()

    async def write_output_chunk(self, pcm16: bytes) -> None:
        if not self.closed and pcm16:
            self.output_chunks.append(pcm16)

    def flush_output(self) -> None:
        self.flushes += 1
        if self._on_flush is not None:
            self._on_flush()

    async def close(self) -> None:
        self.closed = True
        await self.input_queue.put(None)


class FFmpegAudioIO(AudioBridgeIO):
    """Optional local microphone capture via FFmpeg dshow/alsa/avfoundation (PCM16 mono)."""

    def __init__(self, input_rate: int = 24000, audio_device: str = "default", chunk_bytes: int = 4800) -> None:
        self.input_rate = input_rate
        self.audio_device = audio_device
        self.chunk_bytes = chunk_bytes
        self._proc: Optional[subprocess.Popen[bytes]] = None
        self.output_chunks: List[bytes] = []
        self.flushes = 0

    def _ensure_started(self) -> bool:
        if self._proc is not None:
            return True
        ffmpeg = shutil.which("ffmpeg")
        if not ffmpeg:
            return False
        cmd = [
            ffmpeg,
            "-loglevel",
            "quiet",
            "-f",
            "dshow",
            "-i",
            f"audio={self.audio_device}",
            "-ar",
            str(self.input_rate),
            "-ac",
            "1",
            "-f",
            "s16le",
            "pipe:1",
        ]
        creation = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        try:
            self._proc = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                creationflags=creation,
            )
            return True
        except OSError:
            return False

    async def read_input_chunk(self) -> Optional[bytes]:
        if not self._ensure_started() or self._proc is None or self._proc.stdout is None:
            await asyncio.sleep(0.1)
            return None
        loop = asyncio.get_running_loop()
        data = await loop.run_in_executor(None, self._proc.stdout.read, self.chunk_bytes)
        return data or None

    async def write_output_chunk(self, pcm16: bytes) -> None:
        if pcm16:
            self.output_chunks.append(pcm16)

    def flush_output(self) -> None:
        self.flushes += 1
        self.output_chunks.clear()

    async def close(self) -> None:
        if self._proc is not None:
            try:
                self._proc.terminate()
                self._proc.wait(timeout=2)
            except Exception:
                try:
                    self._proc.kill()
                except Exception:
                    pass
            finally:
                if self._proc.stdout is not None:
                    try:
                        self._proc.stdout.close()
                    except Exception:
                        pass
                self._proc = None
