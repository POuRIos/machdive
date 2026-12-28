"""MachDive v3.2.7 ("First Baseline" — Beta) — Trust-layer live-video desktop vision, nonce IPC, epoch invalidation, mandatory idempotency, keyboard & pointer target gates, HUD-bound physical approvals, and key-announced strict audit."""

from .client import MachDiveClient, MachDiveError, find_native_binary

__all__ = ["MachDiveClient", "MachDiveError", "find_native_binary"]
__version__ = "3.2.7"
