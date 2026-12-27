"""CLI entry point for MachDive v3.2.3 Sentinel Velocity Python SDK."""

from __future__ import annotations

import argparse
import base64
import json
import sys
from pathlib import Path

from .client import MachDiveClient


def main() -> None:
    parser = argparse.ArgumentParser(prog="machdive-py", description="MachDive v3.2.3 Sentinel Velocity CLI")
    sub = parser.add_subparsers(dest="cmd", required=True)

    sub.add_parser("status")
    sub.add_parser("windows")
    sub.add_parser("stop")

    p_aud = sub.add_parser("audit")
    p_aud.add_argument("--since-id", type=int, default=0)
    p_aud.add_argument("--limit", type=int, default=50)

    p_obs = sub.add_parser("observe")
    p_obs.add_argument(
        "--mode",
        default="delta_patch",
        choices=["foveal", "delta_patch", "filmstrip", "full", "annotated", "telemetry_only"],
    )
    p_obs.add_argument("--scale", type=float, default=0.55)
    p_obs.add_argument("--elements", action="store_true")
    p_obs.add_argument("--out")

    p_watch = sub.add_parser("watch")
    p_watch.add_argument("--event", default="settle", choices=["settle", "motion", "region_change"])
    p_watch.add_argument("--timeout-ms", type=int, default=3000)
    p_watch.add_argument("--quiet-ms", type=int, default=90)

    p_ev = sub.add_parser("events")
    p_ev.add_argument("--since-id", type=int, default=0)
    p_ev.add_argument("--limit", type=int, default=40)

    p_ref = sub.add_parser("reflex")
    p_ref.add_argument("--json", required=True, help="ReflexRequest JSON or path, or '-' for stdin")

    p_act = sub.add_parser("act")
    p_act.add_argument("--json", required=True, help="JSON steps array or path, or '-' for stdin")
    p_act.add_argument("--with-obs", action="store_true")

    p_clip = sub.add_parser("clip")
    p_clip.add_argument("--seconds", type=float, default=2.0)
    p_clip.add_argument("--out")

    p_int = sub.add_parser("interact")
    p_int.add_argument("text")
    p_int.add_argument("--mode", default="typed", choices=["typed", "voice"])
    p_int.add_argument("--no-execute", action="store_true")

    p_voice = sub.add_parser("voice")
    p_voice.add_argument("--tts", default="auto", choices=["auto", "sapi", "off"])
    p_voice.add_argument("--stt", default="auto", choices=["auto", "whisper", "off"])
    p_voice.add_argument("--device", default="default")
    p_voice.add_argument("--seconds", type=float, default=4.0)

    args = parser.parse_args()
    client = MachDiveClient()

    if args.cmd == "status":
        print(json.dumps(client.status(), indent=2))
    elif args.cmd == "windows":
        print(json.dumps(client.windows(), indent=2))
    elif args.cmd == "stop":
        print(json.dumps(client.stop(), indent=2))
    elif args.cmd == "observe":
        resp = client.observe(mode=args.mode, scale=args.scale, include_elements=args.elements)
        if args.out and resp.get("image_base64"):
            Path(args.out).write_bytes(base64.b64decode(resp["image_base64"]))
        resp.pop("image_base64", None)
        print(json.dumps(resp, indent=2))
    elif args.cmd == "watch":
        print(json.dumps(client.watch(event=args.event, timeout_ms=args.timeout_ms, quiet_ms=args.quiet_ms), indent=2))
    elif args.cmd == "events":
        print(json.dumps(client.events(since_id=args.since_id, limit=args.limit), indent=2))
    elif args.cmd == "audit":
        print(json.dumps(client.audit(since_id=args.since_id, limit=args.limit), indent=2))
    elif args.cmd == "reflex":
        raw = sys.stdin.read() if args.json == "-" else (Path(args.json).read_text(encoding="utf-8") if Path(args.json).is_file() else args.json)
        data = json.loads(raw)
        print(json.dumps(client.reflex(**data), indent=2))
    elif args.cmd == "act":
        raw = sys.stdin.read() if args.json == "-" else (Path(args.json).read_text(encoding="utf-8") if Path(args.json).is_file() else args.json)
        steps = json.loads(raw)
        if isinstance(steps, dict):
            steps = steps.get("steps", [])
        resp = client.act(steps=steps, return_observation=args.with_obs)
        if isinstance(resp.get("observation"), dict):
            resp["observation"].pop("image_base64", None)
        print(json.dumps(resp, indent=2))
    elif args.cmd == "clip":
        print(json.dumps(client.clip(seconds=args.seconds, out_path=args.out), indent=2))
    elif args.cmd == "interact":
        print(json.dumps(client.interact(text=args.text, mode=args.mode, execute=not args.no_execute), indent=2))
    elif args.cmd == "voice":
        from .voice import LiveVoiceSession

        sess = LiveVoiceSession(client, tts_mode=args.tts, stt_mode=args.stt)
        sess.run_interactive_loop(audio_device=args.device, record_seconds=args.seconds)


if __name__ == "__main__":
    main()
