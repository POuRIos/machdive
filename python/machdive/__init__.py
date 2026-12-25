"""MachDive v3.2.1 — Hardened live-video desktop vision, WAL strict audit & modernized provider-agnostic voice layer."""

from .client import MachDiveClient, MachDiveError, find_native_binary

__all__ = ["MachDiveClient", "MachDiveError", "find_native_binary"]
__version__ = "3.2.1"
