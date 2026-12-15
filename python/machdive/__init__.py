"""MachDive — Sub-millisecond live-video desktop vision & ReflexBus control."""

from .client import MachDiveClient, MachDiveError, find_native_binary

__all__ = ["MachDiveClient", "MachDiveError", "find_native_binary"]
__version__ = "1.0.0"
