"""MachDive v3.2.0 — Hardened live-video desktop vision, WAL strict audit & real-time voice interaction."""

from .client import MachDiveClient, MachDiveError, find_native_binary

__all__ = ["MachDiveClient", "MachDiveError", "find_native_binary"]
__version__ = "3.2.0"
