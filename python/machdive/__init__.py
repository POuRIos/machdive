"""MachDive v3.2.5 — Hardened live-video desktop vision, Hybrid Ed25519+SHA-256 security, native Win32 ACLs & GA voice bridges."""

from .client import MachDiveClient, MachDiveError, find_native_binary

__all__ = ["MachDiveClient", "MachDiveError", "find_native_binary"]
__version__ = "3.2.5"
