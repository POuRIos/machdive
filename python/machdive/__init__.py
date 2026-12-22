"""MachDive v3.0.0 — Hardened live-video desktop vision & ReflexBus control."""

from .client import MachDiveClient, MachDiveError, find_native_binary

__all__ = ["MachDiveClient", "MachDiveError", "find_native_binary"]
__version__ = "3.0.0"
