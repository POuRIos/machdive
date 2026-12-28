"""Zero-dependency HTTP/1.1 keep-alive (TCP_NODELAY) + verified owner-only local IPC client for MachDive v3.2.7."""

from __future__ import annotations

import asyncio
import ctypes
import http.client
import json
import os
import queue
import secrets
import shutil
import socket
import subprocess
import sys
import threading
import time
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlencode


class _LocalIpcUnavailable(OSError):
    """Raised when the local owner-only IPC endpoint does not exist (triggers TCP fallback)."""


def _validate_http_token(value: str, label: str) -> None:
    if any(ch in value for ch in ("\r", "\n", "\x00")):
        raise ValueError(f"Forbidden control character in HTTP {label}")


def _verify_unix_peer_uid(peer_uid: int, expected_uid: int) -> None:
    """Raises MachDiveError if a Unix domain socket peer UID does not match the expected owner UID."""
    if int(peer_uid) != int(expected_uid):
        raise MachDiveError(
            f"ipc_server_identity_mismatch: peer uid {peer_uid} != expected owner uid {expected_uid}"
        )


def _norm_exe_path(path_str: str) -> str:
    raw = str(path_str or "").strip()
    if raw.startswith("\\\\?\\"):
        raw = raw[4:]
    if not raw:
        return ""
    try:
        return os.path.normcase(os.path.realpath(raw))
    except OSError:
        return os.path.normcase(os.path.abspath(raw))


def _query_process_sid_win(pid: int) -> str:
    """Returns the string SID of `pid`'s primary token user on Windows."""
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    advapi = ctypes.WinDLL("advapi32", use_last_error=True)
    k32.OpenProcess.restype = ctypes.c_void_p
    k32.OpenProcess.argtypes = [ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32]
    k32.CloseHandle.restype = ctypes.c_int
    k32.CloseHandle.argtypes = [ctypes.c_void_p]
    k32.LocalFree.restype = ctypes.c_void_p
    k32.LocalFree.argtypes = [ctypes.c_void_p]
    advapi.OpenProcessToken.restype = ctypes.c_int
    advapi.OpenProcessToken.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.POINTER(ctypes.c_void_p)]
    advapi.GetTokenInformation.restype = ctypes.c_int
    advapi.GetTokenInformation.argtypes = [
        ctypes.c_void_p,
        ctypes.c_int,
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.POINTER(ctypes.c_uint32),
    ]
    advapi.ConvertSidToStringSidW.restype = ctypes.c_int
    advapi.ConvertSidToStringSidW.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)]

    proc = k32.OpenProcess(0x1000, 0, int(pid))  # PROCESS_QUERY_LIMITED_INFORMATION
    if not proc:
        raise MachDiveError(
            f"ipc_server_identity_mismatch: OpenProcess({pid}) failed with WinError {ctypes.get_last_error()}"
        )
    tok = ctypes.c_void_p()
    try:
        if not advapi.OpenProcessToken(ctypes.c_void_p(proc), 0x0008, ctypes.byref(tok)):  # TOKEN_QUERY
            raise MachDiveError(
                f"ipc_server_identity_mismatch: OpenProcessToken({pid}) failed with WinError {ctypes.get_last_error()}"
            )
        needed = ctypes.c_uint32(0)
        advapi.GetTokenInformation(tok, 1, None, 0, ctypes.byref(needed))  # TokenUser == 1
        if needed.value == 0:
            raise MachDiveError(
                f"ipc_server_identity_mismatch: GetTokenInformation size query failed for pid {pid}"
            )
        buf = ctypes.create_string_buffer(needed.value)
        if not advapi.GetTokenInformation(tok, 1, buf, needed.value, ctypes.byref(needed)):
            raise MachDiveError(
                f"ipc_server_identity_mismatch: GetTokenInformation failed for pid {pid}"
            )
        sid_ptr = ctypes.cast(buf, ctypes.POINTER(ctypes.c_void_p)).contents
        str_sid_ptr = ctypes.c_void_p()
        if not advapi.ConvertSidToStringSidW(sid_ptr, ctypes.byref(str_sid_ptr)):
            raise MachDiveError(
                f"ipc_server_identity_mismatch: ConvertSidToStringSidW failed for pid {pid}"
            )
        try:
            return ctypes.wstring_at(str_sid_ptr.value) if str_sid_ptr.value else ""
        finally:
            if str_sid_ptr.value:
                k32.LocalFree(str_sid_ptr)
    finally:
        if tok and tok.value:
            k32.CloseHandle(tok)
        k32.CloseHandle(ctypes.c_void_p(proc))


def _query_process_image_win(pid: int) -> str:
    """Returns the full executable image path for `pid` on Windows."""
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.OpenProcess.restype = ctypes.c_void_p
    k32.OpenProcess.argtypes = [ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32]
    k32.QueryFullProcessImageNameW.restype = ctypes.c_int
    k32.QueryFullProcessImageNameW.argtypes = [
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.c_wchar_p,
        ctypes.POINTER(ctypes.c_uint32),
    ]
    k32.CloseHandle.restype = ctypes.c_int
    k32.CloseHandle.argtypes = [ctypes.c_void_p]
    proc = k32.OpenProcess(0x1000, 0, int(pid))
    if not proc:
        raise MachDiveError(
            f"ipc_server_identity_mismatch: OpenProcess({pid}) failed with WinError {ctypes.get_last_error()}"
        )
    try:
        size = ctypes.c_uint32(32768)
        buf = ctypes.create_unicode_buffer(size.value)
        if not k32.QueryFullProcessImageNameW(ctypes.c_void_p(proc), 0, buf, ctypes.byref(size)):
            raise MachDiveError(
                f"ipc_server_identity_mismatch: QueryFullProcessImageNameW({pid}) failed with WinError {ctypes.get_last_error()}"
            )
        return str(buf.value)
    finally:
        k32.CloseHandle(ctypes.c_void_p(proc))


def _query_process_start_time(pid: int) -> Optional[int]:
    """Returns OS process creation time for `pid` (Windows FILETIME 100ns ticks; Linux /proc/<pid>/stat starttime)."""
    if pid <= 0:
        return None
    if os.name == "nt":
        class _FILETIME(ctypes.Structure):
            _fields_ = [("dwLowDateTime", ctypes.c_uint32), ("dwHighDateTime", ctypes.c_uint32)]

        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.OpenProcess.restype = ctypes.c_void_p
        k32.OpenProcess.argtypes = [ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32]
        k32.GetProcessTimes.restype = ctypes.c_int
        k32.GetProcessTimes.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(_FILETIME),
            ctypes.POINTER(_FILETIME),
            ctypes.POINTER(_FILETIME),
            ctypes.POINTER(_FILETIME),
        ]
        k32.CloseHandle.restype = ctypes.c_int
        k32.CloseHandle.argtypes = [ctypes.c_void_p]
        proc = k32.OpenProcess(0x1000, 0, int(pid))  # PROCESS_QUERY_LIMITED_INFORMATION
        if not proc:
            return None
        try:
            creation = _FILETIME()
            exit_t = _FILETIME()
            kernel_t = _FILETIME()
            user_t = _FILETIME()
            if not k32.GetProcessTimes(
                ctypes.c_void_p(proc),
                ctypes.byref(creation),
                ctypes.byref(exit_t),
                ctypes.byref(kernel_t),
                ctypes.byref(user_t),
            ):
                return None
            ticks = (int(creation.dwHighDateTime) << 32) | int(creation.dwLowDateTime)
            return ticks if ticks > 0 else None
        finally:
            k32.CloseHandle(ctypes.c_void_p(proc))
    stat_path = Path(f"/proc/{int(pid)}/stat")
    if stat_path.is_file():
        try:
            txt = stat_path.read_text(encoding="ascii", errors="replace")
            after_comm = txt.rsplit(")", 1)[1]
            fields = after_comm.split()
            val = int(fields[19])
            return val if val > 0 else None
        except Exception:
            return None
    return None


def _verify_win_pipe_server(
    k32: Any,
    handle: Any,
    expected_pid: Optional[int],
    expected_exe: Optional[str],
    expected_start_time: Optional[int] = None,
) -> None:
    """Verifies Windows named-pipe server PID, token user SID, and executable path before auth."""
    k32.GetNamedPipeServerProcessId.restype = ctypes.c_int
    k32.GetNamedPipeServerProcessId.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint32)]
    server_pid_c = ctypes.c_uint32(0)
    if not k32.GetNamedPipeServerProcessId(ctypes.c_void_p(handle), ctypes.byref(server_pid_c)):
        raise MachDiveError(
            f"ipc_server_identity_mismatch: GetNamedPipeServerProcessId failed with WinError {ctypes.get_last_error()}"
        )
    server_pid = int(server_pid_c.value)
    if expected_pid and server_pid != int(expected_pid):
        raise MachDiveError(
            f"ipc_server_identity_mismatch: server pid {server_pid} != expected daemon_pid {expected_pid}"
        )
    my_sid = _query_process_sid_win(os.getpid())
    srv_sid = _query_process_sid_win(server_pid)
    if not my_sid or my_sid != srv_sid:
        raise MachDiveError(
            "ipc_server_identity_mismatch: pipe server token SID does not match current user SID"
        )
    if expected_exe:
        srv_exe = _norm_exe_path(_query_process_image_win(server_pid))
        exp_exe = _norm_exe_path(expected_exe)
        if not srv_exe or srv_exe != exp_exe:
            raise MachDiveError(
                f"ipc_server_identity_mismatch: server exe '{srv_exe}' != expected daemon_exe '{exp_exe}'"
            )
    if expected_start_time and expected_start_time > 0:
        live_start = _query_process_start_time(server_pid)
        if live_start is None or int(live_start) != int(expected_start_time):
            raise MachDiveError(
                f"ipc_server_identity_mismatch: server start_time {live_start} != expected {expected_start_time}"
            )


class _LocalIpcHttpConn:
    """Persistent pure-stdlib HTTP/1.1 keep-alive connection over Windows Named Pipe or AF_UNIX."""

    def __init__(
        self,
        ipc_path: str,
        port: int,
        timeout: float = 15.0,
        expected_pid: Optional[int] = None,
        expected_exe: Optional[str] = None,
        expected_start_time: Optional[int] = None,
    ) -> None:
        self.ipc_path = ipc_path
        self.port = port
        self.timeout = timeout
        self.expected_pid = expected_pid
        self.expected_exe = expected_exe
        self.expected_start_time = expected_start_time
        self._buf = bytearray()
        self._closed = False
        self._handle: Any = None
        self._event: Any = None
        self._sock: Optional[socket.socket] = None
        self._k32: Any = None
        if os.name == "nt":
            self._connect_win_pipe(timeout)
        else:
            self._connect_unix_sock(timeout)

    def _connect_win_pipe(self, timeout: float) -> None:
        class _OVERLAPPED(ctypes.Structure):
            _fields_ = [
                ("Internal", ctypes.c_size_t),
                ("InternalHigh", ctypes.c_size_t),
                ("Offset", ctypes.c_uint32),
                ("OffsetHigh", ctypes.c_uint32),
                ("hEvent", ctypes.c_void_p),
            ]

        self._overlapped_cls = _OVERLAPPED
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.CreateFileW.restype = ctypes.c_void_p
        k32.CreateFileW.argtypes = [
            ctypes.c_wchar_p,
            ctypes.c_uint32,
            ctypes.c_uint32,
            ctypes.c_void_p,
            ctypes.c_uint32,
            ctypes.c_uint32,
            ctypes.c_void_p,
        ]
        k32.CreateEventW.restype = ctypes.c_void_p
        k32.CreateEventW.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_int, ctypes.c_wchar_p]
        k32.ResetEvent.restype = ctypes.c_int
        k32.ResetEvent.argtypes = [ctypes.c_void_p]
        k32.ReadFile.restype = ctypes.c_int
        k32.ReadFile.argtypes = [
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_uint32,
            ctypes.POINTER(ctypes.c_uint32),
            ctypes.c_void_p,
        ]
        k32.WriteFile.restype = ctypes.c_int
        k32.WriteFile.argtypes = [
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_uint32,
            ctypes.POINTER(ctypes.c_uint32),
            ctypes.c_void_p,
        ]
        k32.WaitForSingleObject.restype = ctypes.c_uint32
        k32.WaitForSingleObject.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
        k32.GetOverlappedResult.restype = ctypes.c_int
        k32.GetOverlappedResult.argtypes = [
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.POINTER(ctypes.c_uint32),
            ctypes.c_int,
        ]
        k32.CancelIoEx.restype = ctypes.c_int
        k32.CancelIoEx.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
        k32.CloseHandle.restype = ctypes.c_int
        k32.CloseHandle.argtypes = [ctypes.c_void_p]
        k32.WaitNamedPipeW.restype = ctypes.c_int
        k32.WaitNamedPipeW.argtypes = [ctypes.c_wchar_p, ctypes.c_uint32]
        self._k32 = k32

        generic_rw = 0xC0000000
        open_existing = 3
        file_flag_overlapped = 0x40000000
        security_sqos_present = 0x00100000
        security_identification = 0x00010000
        create_flags = file_flag_overlapped | security_sqos_present | security_identification
        invalid = ctypes.c_void_p(-1).value
        error_file_not_found = 2
        error_pipe_busy = 231
        deadline = time.monotonic() + max(0.5, min(timeout, 5.0))
        while True:
            handle = k32.CreateFileW(
                self.ipc_path,
                generic_rw,
                0,
                None,
                open_existing,
                create_flags,
                None,
            )
            if handle and handle != invalid:
                # H1: Verify server PID, token user SID, and executable image path BEFORE sending any credentials.
                try:
                    _verify_win_pipe_server(
                        k32,
                        handle,
                        self.expected_pid,
                        self.expected_exe,
                        self.expected_start_time,
                    )
                except Exception:
                    k32.CloseHandle(ctypes.c_void_p(handle))
                    raise
                ev = k32.CreateEventW(None, 1, 0, None)
                if not ev:
                    k32.CloseHandle(ctypes.c_void_p(handle))
                    raise OSError(f"CreateEventW failed: WinError {ctypes.get_last_error()}")
                self._handle = handle
                self._event = ev
                self._read_buf_size = 262144
                self._read_buf = ctypes.create_string_buffer(self._read_buf_size)
                self._nread = ctypes.c_uint32(0)
                self._nwrit = ctypes.c_uint32(0)
                return
            err = ctypes.get_last_error()
            if err == error_file_not_found:
                raise _LocalIpcUnavailable(f"Named pipe not found: {self.ipc_path}")
            if err == error_pipe_busy and time.monotonic() < deadline:
                k32.WaitNamedPipeW(self.ipc_path, 100)
                continue
            raise OSError(f"CreateFileW failed for {self.ipc_path}: WinError {err}")

    def _connect_unix_sock(self, timeout: float) -> None:
        if not hasattr(socket, "AF_UNIX") or not os.path.exists(self.ipc_path):
            raise _LocalIpcUnavailable(f"Unix socket not found: {self.ipc_path}")
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        try:
            sock.connect(self.ipc_path)
            # H1: Verify Unix peer credentials before sending any bearer token.
            if hasattr(socket, "SO_PEERCRED") and hasattr(os, "geteuid"):
                import struct

                creds = sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
                peer_pid, peer_uid, _peer_gid = struct.unpack("3i", creds)
                _verify_unix_peer_uid(peer_uid, os.geteuid())
                if self.expected_pid and peer_pid != int(self.expected_pid):
                    raise MachDiveError(
                        f"ipc_server_identity_mismatch: peer pid {peer_pid} != expected daemon_pid {self.expected_pid}"
                    )
            elif hasattr(os, "geteuid"):
                # macOS fallback using LOCAL_PEERCRED (SOL_LOCAL=0, LOCAL_PEERCRED=0x001).
                import struct

                try:
                    raw = sock.getsockopt(0, 0x001, 76)
                    if len(raw) >= 8:
                        _cr_ver, cr_uid = struct.unpack("II", raw[:8])
                        _verify_unix_peer_uid(cr_uid, os.geteuid())
                except MachDiveError:
                    raise
                except OSError as exc:
                    raise MachDiveError(
                        f"ipc_server_identity_mismatch: unable to verify Unix peer credentials: {exc}"
                    ) from exc
        except MachDiveError:
            sock.close()
            raise
        except OSError as exc:
            sock.close()
            raise _LocalIpcUnavailable(f"Unix socket connect failed: {exc}") from exc
        self._sock = sock

    def _write_all(self, data: bytes, timeout: Optional[float] = None) -> None:
        if self._closed:
            raise ConnectionError("IPC connection closed")
        eff_timeout = self.timeout if timeout is None else max(0.05, timeout)
        if self._k32 is not None:
            view = memoryview(data)
            sent = 0
            nwrit = self._nwrit
            total = len(data)
            timeout_ms = max(50, int(eff_timeout * 1000))
            while sent < total:
                chunk = data if sent == 0 else bytes(view[sent:])
                nwrit.value = 0
                self._k32.ResetEvent(ctypes.c_void_p(self._event))
                ov = self._overlapped_cls(hEvent=self._event)
                ok = self._k32.WriteFile(
                    ctypes.c_void_p(self._handle),
                    chunk,
                    len(chunk),
                    ctypes.byref(nwrit),
                    ctypes.byref(ov),
                )
                if not ok:
                    err = ctypes.get_last_error()
                    if err == 997:  # ERROR_IO_PENDING
                        wait_rc = int(
                            self._k32.WaitForSingleObject(ctypes.c_void_p(self._event), timeout_ms)
                        )
                        if wait_rc == 258:  # WAIT_TIMEOUT
                            self._k32.CancelIoEx(ctypes.c_void_p(self._handle), ctypes.byref(ov))
                            self._k32.GetOverlappedResult(
                                ctypes.c_void_p(self._handle),
                                ctypes.byref(ov),
                                ctypes.byref(nwrit),
                                1,
                            )
                            raise TimeoutError("Named pipe write timed out")
                        if not self._k32.GetOverlappedResult(
                            ctypes.c_void_p(self._handle),
                            ctypes.byref(ov),
                            ctypes.byref(nwrit),
                            0,
                        ):
                            raise ConnectionError(
                                f"Pipe write completion failed: WinError {ctypes.get_last_error()}"
                            )
                    else:
                        raise ConnectionError(f"Pipe write failed: WinError {err}")
                if nwrit.value == 0:
                    raise ConnectionError("Pipe write transferred 0 bytes")
                sent += nwrit.value
        elif self._sock is not None:
            self._sock.settimeout(eff_timeout)
            self._sock.sendall(data)

    def _read_some(self, n: int = 262144, timeout: Optional[float] = None) -> bytes:
        if self._closed:
            return b""
        eff_timeout = self.timeout if timeout is None else max(0.05, timeout)
        if self._k32 is not None:
            buf = self._read_buf if n <= self._read_buf_size else ctypes.create_string_buffer(n)
            nread = self._nread
            nread.value = 0
            timeout_ms = max(50, int(eff_timeout * 1000))
            self._k32.ResetEvent(ctypes.c_void_p(self._event))
            ov = self._overlapped_cls(hEvent=self._event)
            ok = self._k32.ReadFile(
                ctypes.c_void_p(self._handle),
                buf,
                n,
                ctypes.byref(nread),
                ctypes.byref(ov),
            )
            if not ok:
                err = ctypes.get_last_error()
                if err == 997:  # ERROR_IO_PENDING
                    wait_rc = int(
                        self._k32.WaitForSingleObject(ctypes.c_void_p(self._event), timeout_ms)
                    )
                    if wait_rc == 258:  # WAIT_TIMEOUT
                        self._k32.CancelIoEx(ctypes.c_void_p(self._handle), ctypes.byref(ov))
                        self._k32.GetOverlappedResult(
                            ctypes.c_void_p(self._handle),
                            ctypes.byref(ov),
                            ctypes.byref(nread),
                            1,
                        )
                        raise TimeoutError("Named pipe read timed out")
                    if not self._k32.GetOverlappedResult(
                        ctypes.c_void_p(self._handle),
                        ctypes.byref(ov),
                        ctypes.byref(nread),
                        0,
                    ):
                        return b""
                else:
                    return b""
            if nread.value == 0:
                return b""
            return buf.raw[: nread.value]
        if self._sock is not None:
            self._sock.settimeout(eff_timeout)
            return self._sock.recv(n)
        return b""

    def _read_until(self, sep: bytes, timeout: Optional[float] = None, max_bytes: int = 0) -> bytes:
        while True:
            idx = self._buf.find(sep)
            if idx != -1:
                end = idx + len(sep)
                if max_bytes and end > max_bytes:
                    raise ConnectionError("IPC HTTP header exceeds limit")
                out = bytes(self._buf[:end])
                del self._buf[:end]
                return out
            if max_bytes and len(self._buf) > max_bytes:
                raise ConnectionError("IPC HTTP header exceeds limit")
            chunk = self._read_some(262144, timeout=timeout)
            if not chunk:
                raise ConnectionError("EOF reading IPC HTTP header")
            self._buf.extend(chunk)

    def _read_exact(self, n: int, timeout: Optional[float] = None) -> bytes:
        while len(self._buf) < n:
            chunk = self._read_some(max(262144, n - len(self._buf)), timeout=timeout)
            if not chunk:
                raise ConnectionError("EOF reading IPC HTTP body")
            self._buf.extend(chunk)
        out = bytes(self._buf[:n])
        del self._buf[:n]
        return out

    def _read_line(self, timeout: Optional[float] = None) -> bytes:
        return self._read_until(b"\n", timeout=timeout)

    def _read_chunked(self, timeout: Optional[float] = None) -> bytes:
        parts: List[bytes] = []
        while True:
            line = self._read_line(timeout=timeout)
            size = int(line.split(b";", 1)[0].strip(), 16)
            if size == 0:
                # Drain optional trailer lines until the terminating empty line.
                while True:
                    trailer = self._read_line(timeout=timeout)
                    if trailer in (b"\r\n", b"\n"):
                        break
                break
            parts.append(self._read_exact(size, timeout=timeout))
            self._read_exact(2, timeout=timeout)
        return b"".join(parts)

    def request(
        self,
        method: str,
        path: str,
        body: Optional[bytes],
        headers: Dict[str, str],
        timeout: Optional[float] = None,
    ) -> Tuple[int, Dict[str, str], bytes, bool]:
        _validate_http_token(method, "method")
        _validate_http_token(path, "path")
        eff_timeout = self.timeout if timeout is None else max(0.05, timeout)
        lines = [f"{method} {path} HTTP/1.1", f"Host: 127.0.0.1:{self.port}"]
        for k, v in headers.items():
            _validate_http_token(k, "header name")
            _validate_http_token(str(v), "header value")
            if k.lower() == "host":
                continue
            lines.append(f"{k}: {v}")
        if body is not None:
            lines.append(f"Content-Length: {len(body)}")
        raw_req = ("\r\n".join(lines) + "\r\n\r\n").encode("ascii")
        if body:
            raw_req += body
        self._write_all(raw_req, timeout=eff_timeout)

        header_block = self._read_until(b"\r\n\r\n", timeout=eff_timeout, max_bytes=65536).decode(
            "latin-1"
        )
        h_lines = header_block.split("\r\n")
        status_parts = h_lines[0].split(" ", 2)
        status = int(status_parts[1]) if len(status_parts) >= 2 else 500
        resp_headers: Dict[str, str] = {}
        for hl in h_lines[1:]:
            if ":" in hl:
                k, v = hl.split(":", 1)
                resp_headers[k.strip().lower()] = v.strip()

        if method.upper() == "HEAD" or status in (204, 304):
            raw_body = b""
        elif "chunked" in resp_headers.get("transfer-encoding", "").lower():
            raw_body = self._read_chunked(timeout=eff_timeout)
        elif "content-length" in resp_headers:
            cl = int(resp_headers["content-length"])
            raw_body = self._read_exact(cl, timeout=eff_timeout) if cl > 0 else b""
        else:
            chunks: List[bytes] = [bytes(self._buf)]
            self._buf.clear()
            while True:
                c = self._read_some(65536, timeout=eff_timeout)
                if not c:
                    break
                chunks.append(c)
            raw_body = b"".join(chunks)
            return status, resp_headers, raw_body, False

        conn_hdr = resp_headers.get("connection", "").lower()
        keep = "close" not in conn_hdr and status < 500
        return status, resp_headers, raw_body, keep

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        if self._k32 is not None:
            if self._event:
                try:
                    self._k32.CloseHandle(ctypes.c_void_p(self._event))
                except Exception:
                    pass
                self._event = None
            if self._handle:
                try:
                    self._k32.CloseHandle(ctypes.c_void_p(self._handle))
                except Exception:
                    pass
                self._handle = None
        if self._sock is not None:
            try:
                self._sock.close()
            except Exception:
                pass
            self._sock = None


class MachDiveError(RuntimeError):
    """Raised when the MachDive daemon or binary returns an error."""

    def __init__(
        self,
        message: str,
        status_code: Optional[int] = None,
        retry_after: Optional[float] = None,
        payload: Optional[Dict[str, Any]] = None,
    ) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.retry_after = retry_after
        self.payload = payload


def session_file_path() -> Path:
    home = os.environ.get("USERPROFILE") or os.environ.get("HOME") or str(Path.home())
    return Path(home) / ".machdive" / "session.json"


def find_native_binary() -> Optional[Path]:
    """Locates the compiled Rust `machdive` binary if available."""
    exe_name = "machdive.exe" if os.name == "nt" else "machdive"
    env_bin = os.environ.get("MACHDIVE_BIN")
    if env_bin and Path(env_bin).is_file():
        return Path(env_bin)

    which = shutil.which(exe_name) or shutil.which("machdive")
    if which:
        return Path(which)

    repo_root = Path(__file__).resolve().parents[2]
    candidates = [
        repo_root / "target" / "x86_64-pc-windows-gnullvm" / "release" / exe_name,
        repo_root / "target" / "release" / exe_name,
        repo_root / "target" / "debug" / exe_name,
        Path.home() / ".machdive" / "bin" / exe_name,
    ]
    for c in candidates:
        if c.is_file():
            return c
    return None


class MachDiveClient:
    """Persistent HTTP/1.1 keep-alive + verified owner-only local IPC client for MachDive v3.2.7 (Sentinel Trust).

    Security invariant: Admin tokens are NEVER read from `~/.machdive/session.json`.
    Pass `token=` explicitly or set the `MACHDIVE_ADMIN_TOKEN` environment variable.
    By default, `allow_fallback=False` so missing native binaries NEVER silently downgrade
    to the restricted experimental Python fallback.
    """

    def __init__(
        self,
        port: int = 17420,
        fps: int = 60,
        auto_start: bool = True,
        startup_timeout: float = 8.0,
        role: str = "operator",
        token: Optional[str] = None,
        extra_args: Optional[List[str]] = None,
        allow_fallback: bool = False,
        require_native_hooks: bool = False,
        require_strict_audit: bool = False,
        insecure_ipc_name: bool = False,
    ) -> None:
        self.default_port = port
        self.fps = fps
        self.auto_start = auto_start
        self.startup_timeout = startup_timeout
        self.role = role.strip().lower()
        self._extra_args = list(extra_args or [])
        self.allow_fallback = allow_fallback
        self.require_native_hooks = require_native_hooks
        self.require_strict_audit = require_strict_audit or ("--strict-audit" in self._extra_args)
        self.insecure_ipc_name = insecure_ipc_name
        if token is None and self.role == "admin":
            env_adm = os.environ.get("MACHDIVE_ADMIN_TOKEN", "").strip()
            token = env_adm if env_adm else None
        self._explicit_token = token
        self._proc: Optional[subprocess.Popen[bytes]] = None
        self._port: Optional[int] = None
        self._session_port: Optional[int] = None
        self._session_id: Optional[str] = None
        self._daemon_pid: Optional[int] = None
        self._daemon_start_time: Optional[int] = None
        self._daemon_exe: Optional[str] = None
        self._ipc_path: Optional[str] = None
        self._tcp_verified_port: Optional[int] = None
        self._token: Optional[str] = token
        self._refresh_token: Optional[str] = None
        self._conn_pool: queue.LifoQueue[http.client.HTTPConnection] = queue.LifoQueue(maxsize=8)
        self._ipc_pool: queue.LifoQueue[_LocalIpcHttpConn] = queue.LifoQueue(maxsize=8)
        self._ipc_disabled_port: Optional[int] = None
        self._lock = threading.Lock()

    def _ipc_endpoint_for_port(self, port: int) -> Optional[str]:
        if self._ipc_path:
            return self._ipc_path
        if not self.insecure_ipc_name:
            return None
        if os.name == "nt":
            return rf"\\.\pipe\machdive-{port}"
        return str(session_file_path().parent / f"machdive-{port}.sock")

    def _close_conn(self) -> None:
        while True:
            try:
                conn = self._conn_pool.get_nowait()
                try:
                    conn.close()
                except Exception:
                    pass
            except queue.Empty:
                break
        while True:
            try:
                ipc = self._ipc_pool.get_nowait()
                ipc.close()
            except queue.Empty:
                break

    def _checkout_ipc_conn(self, timeout: float = 15.0) -> _LocalIpcHttpConn:
        endpoint = self._ipc_endpoint_for_port(self._port) if self._port else None
        if not endpoint:
            raise _LocalIpcUnavailable("No authenticated ipc_path in session.json")
        while True:
            try:
                ipc = self._ipc_pool.get_nowait()
            except queue.Empty:
                break
            if ipc.port == self._port and ipc.ipc_path == endpoint and not ipc._closed:
                return ipc
            ipc.close()
        return _LocalIpcHttpConn(
            endpoint,
            self._port,
            timeout=timeout,
            expected_pid=self._daemon_pid,
            expected_exe=self._daemon_exe,
            expected_start_time=self._daemon_start_time,
        )

    def _checkin_ipc_conn(self, ipc: _LocalIpcHttpConn) -> None:
        if ipc.port != self._port or ipc._closed:
            ipc.close()
            return
        try:
            self._ipc_pool.put_nowait(ipc)
        except queue.Full:
            ipc.close()

    def _checkout_conn(self, timeout: float = 15.0) -> http.client.HTTPConnection:
        while True:
            try:
                conn = self._conn_pool.get_nowait()
            except queue.Empty:
                break
            if conn.port == self._port and conn.sock is not None:
                conn.timeout = timeout
                try:
                    conn.sock.settimeout(timeout)
                    return conn
                except OSError:
                    try:
                        conn.close()
                    except Exception:
                        pass
            else:
                try:
                    conn.close()
                except Exception:
                    pass
        conn = http.client.HTTPConnection("127.0.0.1", self._port, timeout=timeout)
        conn.connect()
        if conn.sock is not None:
            try:
                conn.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            except OSError:
                pass
        return conn

    def _checkin_conn(self, conn: http.client.HTTPConnection) -> None:
        if conn.port != self._port or conn.sock is None:
            try:
                conn.close()
            except Exception:
                pass
            return
        try:
            self._conn_pool.put_nowait(conn)
        except queue.Full:
            try:
                conn.close()
            except Exception:
                pass

    def _load_session(self) -> bool:
        path = session_file_path()
        if not path.is_file():
            return False
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            new_port = int(data["port"])
            if self._port != new_port:
                self._close_conn()
                self._tcp_verified_port = None
            self._port = new_port
            self._session_port = new_port
            self._session_id = str(data["session_id"]) if data.get("session_id") else None
            raw_pid = data.get("daemon_pid") or data.get("pid")
            self._daemon_pid = int(raw_pid) if raw_pid else None
            raw_start = data.get("daemon_start_time")
            self._daemon_start_time = int(raw_start) if raw_start else None
            self._daemon_exe = str(data["daemon_exe"]) if data.get("daemon_exe") else None
            self._ipc_path = str(data["ipc_path"]) if data.get("ipc_path") else None
            if data.get("refresh_token"):
                self._refresh_token = str(data["refresh_token"])
            if self._explicit_token is not None:
                self._token = self._explicit_token
            elif self.role == "admin":
                # Never load admin tokens from disk.
                return True
            else:
                tokens = data.get("tokens")
                if isinstance(tokens, dict) and tokens.get(self.role):
                    self._token = str(tokens[self.role])
                elif data.get("token"):
                    self._token = str(data["token"])
            return True
        except Exception:
            return False

    def _verify_tcp_whoami(self, timeout: float = 3.0) -> None:
        """H1: Verifies unauthenticated GET /session/whoami matches session.json before sending bearer tokens."""
        if not self._port:
            return
        if self._session_port is not None and self._port != self._session_port:
            raise MachDiveError(
                f"tcp_server_identity_mismatch: target port {self._port} != session.json port {self._session_port}"
            )
        if not self._session_id and not self._daemon_pid:
            return
        if self._tcp_verified_port == self._port:
            return
        conn = http.client.HTTPConnection("127.0.0.1", self._port, timeout=timeout)
        try:
            conn.request("GET", "/session/whoami", headers={"Connection": "close"})
            resp = conn.getresponse()
            raw = resp.read()
        finally:
            conn.close()
        if resp.status != 200:
            raise MachDiveError(
                f"tcp_server_identity_mismatch: GET /session/whoami returned HTTP {resp.status}"
            )
        try:
            info = json.loads(raw.decode("utf-8"))
        except Exception as exc:
            raise MachDiveError(
                f"tcp_server_identity_mismatch: invalid /session/whoami JSON: {exc}"
            ) from exc
        if self._session_id and str(info.get("session_id", "")) != self._session_id:
            raise MachDiveError(
                "tcp_server_identity_mismatch: /session/whoami session_id does not match session.json"
            )
        if self._daemon_pid and int(info.get("daemon_pid", 0) or 0) != self._daemon_pid:
            raise MachDiveError(
                "tcp_server_identity_mismatch: /session/whoami daemon_pid does not match session.json"
            )
        if self._daemon_start_time and self._daemon_start_time > 0:
            got_start = int(info.get("daemon_start_time", 0) or 0)
            if got_start != self._daemon_start_time:
                raise MachDiveError(
                    "tcp_server_identity_mismatch: /session/whoami daemon_start_time does not match session.json"
                )
            if self._daemon_pid:
                live_start = _query_process_start_time(self._daemon_pid)
                if live_start is None or int(live_start) != self._daemon_start_time:
                    raise MachDiveError(
                        "tcp_server_identity_mismatch: live OS daemon start_time does not match session.json"
                    )
        self._tcp_verified_port = self._port

    def _health_ok(self) -> bool:
        if not self._port:
            return False
        try:
            conn = http.client.HTTPConnection("127.0.0.1", self._port, timeout=0.6)
            conn.request("GET", "/health")
            resp = conn.getresponse()
            resp.read()
            ok = resp.status == 200
            conn.close()
            return ok
        except Exception:
            return False

    def _verify_capabilities(self) -> None:
        if not (self.require_native_hooks or self.require_strict_audit):
            return
        st = self.status()
        if self.require_native_hooks and not st.get("safety", {}).get("hardware_hooks_active", False):
            raise MachDiveError(
                "Connected daemon does not provide active native hardware safety hooks "
                f"(backend={st.get('capture_backend')})"
            )
        if self.require_strict_audit and not (st.get("strict_audit", False) and st.get("audit_wal_active", False)):
            raise MachDiveError(
                "Connected daemon does not provide durable write-ahead --strict-audit guarantees"
            )

    def ensure_running(self) -> None:
        if self._port and self._token:
            return
        if self._load_session() and self._health_ok():
            self._verify_capabilities()
            return
        if not self.auto_start:
            raise MachDiveError("MachDive daemon is not running and auto_start=False")

        env = os.environ.copy()
        if self.role == "admin":
            if not self._explicit_token:
                self._explicit_token = secrets.token_hex(32)
                self._token = self._explicit_token
            env["MACHDIVE_ADMIN_TOKEN"] = self._explicit_token

        native = find_native_binary()
        if native:
            cmd = [str(native), "daemon", "--port", str(self.default_port), "--fps", str(self.fps)]
        else:
            if not self.allow_fallback:
                raise MachDiveError(
                    "Native Rust `machdive` binary not found. Refusing silent downgrade to restricted Python fallback "
                    "(pass allow_fallback=True only when reduced experimental capabilities are acceptable)."
                )
            if self.require_native_hooks or self.require_strict_audit:
                raise MachDiveError(
                    "Native Rust `machdive` binary is required for native hardware hooks or --strict-audit WAL; "
                    "Python fallback cannot satisfy these requirements."
                )
            cmd = [
                sys.executable,
                "-m",
                "machdive.fallback_daemon",
                "--i-understand-no-security-guarantees",
                "--port",
                str(self.default_port),
                "--fps",
                str(self.fps),
            ]
        cmd.extend(self._extra_args)

        creation_flags = 0
        if os.name == "nt":
            creation_flags = getattr(subprocess, "CREATE_NO_WINDOW", 0) | getattr(
                subprocess, "DETACHED_PROCESS", 0
            )

        self._proc = subprocess.Popen(
            cmd,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            env=env,
            creationflags=creation_flags,
        )

        deadline = time.monotonic() + self.startup_timeout
        while time.monotonic() < deadline:
            if self._load_session() and self._health_ok():
                self._verify_capabilities()
                return
            time.sleep(0.05)
        raise MachDiveError("Timed out waiting for MachDive daemon to become healthy")

    def refresh_session(self) -> Dict[str, Any]:
        """Renews non-admin tokens via POST /session/refresh using verified IPC or verified TCP (H1)."""
        self._load_session()
        if not self._port or not self._refresh_token:
            raise MachDiveError("No refresh_token available in session.json")
        body = json.dumps({"refresh_token": self._refresh_token}).encode("utf-8")
        headers = {"Content-Type": "application/json", "Connection": "close"}
        data: Optional[Dict[str, Any]] = None
        if self._ipc_path and self._ipc_disabled_port != self._port:
            ipc: Optional[_LocalIpcHttpConn] = None
            try:
                ipc = self._checkout_ipc_conn(timeout=5.0)
                status, _resp_headers, raw, _keep = ipc.request(
                    "POST", "/session/refresh", body=body, headers=headers, timeout=5.0
                )
                if status >= 400:
                    raise MachDiveError(
                        f"HTTP {status} on /session/refresh: {raw.decode('utf-8', 'replace')}"
                    )
                data = json.loads(raw.decode("utf-8"))
            except _LocalIpcUnavailable:
                if ipc is not None:
                    ipc.close()
                raise MachDiveError(
                    f"ipc_server_identity_mismatch: expected IPC endpoint unavailable: {self._ipc_path}"
                )
            finally:
                if ipc is not None:
                    ipc.close()
        if data is None:
            # H1: Always verify /session/whoami (session_id, daemon_pid, daemon_start_time) before transmitting refresh_token.
            self._verify_tcp_whoami(timeout=3.0)
            conn = http.client.HTTPConnection("127.0.0.1", self._port, timeout=5.0)
            try:
                conn.request(
                    "POST",
                    "/session/refresh",
                    body=body,
                    headers=headers,
                )
                resp = conn.getresponse()
                raw = resp.read()
                if resp.status >= 400:
                    raise MachDiveError(f"HTTP {resp.status} on /session/refresh: {raw.decode('utf-8', 'replace')}")
                data = json.loads(raw.decode("utf-8"))
            finally:
                conn.close()
        self._refresh_token = data.get("refresh_token", self._refresh_token)
        if self.role != "admin" and self._explicit_token is None:
            key = "observer_token" if self.role == "observer" else "operator_token"
            if data.get(key):
                self._token = str(data[key])
        self._load_session()
        return data

    def _raw_http_once(
        self,
        method: str,
        path: str,
        body: Optional[bytes],
        headers: Dict[str, str],
        timeout: float,
        use_token: str,
    ) -> Tuple[Optional[Dict[str, Any]], bool, str]:
        """Executes a single HTTP attempt over verified IPC or loopback TCP.
        Returns `(json_result, need_refresh_401, active_token)`.
        """
        # Fast path: owner-only local IPC (Named Pipe on Windows / Unix domain socket on POSIX).
        if self._port and self._ipc_disabled_port != self._port:
            ipc: Optional[_LocalIpcHttpConn] = None
            ipc_keep = False
            try:
                ipc = self._checkout_ipc_conn(timeout=timeout)
                status, resp_headers, raw, ipc_keep = ipc.request(
                    method, path, body=body, headers=headers, timeout=timeout
                )
                retry_hdr = resp_headers.get("retry-after")
                if status == 401:
                    if ipc_keep:
                        self._checkin_ipc_conn(ipc)
                        ipc = None
                    return None, True, use_token
                if status >= 400:
                    msg = raw.decode("utf-8", errors="replace")
                    if use_token and use_token in msg:
                        msg = msg.replace(use_token, "[REDACTED]")
                    parsed_payload: Optional[Dict[str, Any]] = None
                    try:
                        p = json.loads(msg)
                        if isinstance(p, dict):
                            parsed_payload = p
                    except Exception:
                        pass
                    retry_after: Optional[float] = None
                    if retry_hdr:
                        try:
                            retry_after = float(retry_hdr)
                        except ValueError:
                            retry_after = None
                    elif parsed_payload and parsed_payload.get("retry_after_secs") is not None:
                        try:
                            retry_after = float(parsed_payload["retry_after_secs"])
                        except (TypeError, ValueError):
                            retry_after = None
                    if ipc_keep:
                        self._checkin_ipc_conn(ipc)
                        ipc = None
                    raise MachDiveError(
                        f"HTTP {status} on {path}: {msg}",
                        status_code=status,
                        retry_after=retry_after,
                        payload=parsed_payload,
                    )
                if ipc_keep:
                    self._checkin_ipc_conn(ipc)
                    ipc = None
                return json.loads(raw.decode("utf-8")), False, use_token
            except _LocalIpcUnavailable:
                if self._ipc_path:
                    if ipc is not None:
                        ipc.close()
                    raise MachDiveError(
                        f"ipc_server_identity_mismatch: expected IPC endpoint unavailable: {self._ipc_path}"
                    )
                self._ipc_disabled_port = self._port
                if ipc is not None:
                    ipc.close()
            except MachDiveError:
                raise
            finally:
                if ipc is not None and not ipc_keep:
                    ipc.close()

        self._verify_tcp_whoami(timeout=min(timeout, 3.0))
        conn: Optional[http.client.HTTPConnection] = None
        keep = False
        try:
            conn = self._checkout_conn(timeout=timeout)
            conn.request(method, path, body=body, headers=headers)
            resp = conn.getresponse()
            raw = resp.read()
            retry_hdr = resp.getheader("Retry-After")
            keep = resp.status < 500 and not resp.will_close
            if resp.status == 401:
                if keep:
                    self._checkin_conn(conn)
                    conn = None
                return None, True, use_token
            if resp.status >= 400:
                msg = raw.decode("utf-8", errors="replace")
                if use_token and use_token in msg:
                    msg = msg.replace(use_token, "[REDACTED]")
                parsed_payload: Optional[Dict[str, Any]] = None
                try:
                    p = json.loads(msg)
                    if isinstance(p, dict):
                        parsed_payload = p
                except Exception:
                    pass
                retry_after: Optional[float] = None
                if retry_hdr:
                    try:
                        retry_after = float(retry_hdr)
                    except ValueError:
                        retry_after = None
                elif parsed_payload and parsed_payload.get("retry_after_secs") is not None:
                    try:
                        retry_after = float(parsed_payload["retry_after_secs"])
                    except (TypeError, ValueError):
                        retry_after = None
                if keep:
                    self._checkin_conn(conn)
                    conn = None
                raise MachDiveError(
                    f"HTTP {resp.status} on {path}: {msg}",
                    status_code=resp.status,
                    retry_after=retry_after,
                    payload=parsed_payload,
                )
            if keep:
                self._checkin_conn(conn)
                conn = None
            return json.loads(raw.decode("utf-8")), False, use_token
        finally:
            if conn is not None and not keep:
                try:
                    conn.close()
                except Exception:
                    pass

    def _reconcile_ambiguous_mutating(self, idem_key: str, orig_err: Exception, path: str) -> Optional[Dict[str, Any]]:
        """H3: After an ambiguous mutating error (timeout/reset/5xx), query GET /tx/status BEFORE retrying.
        Returns stored result if committed, raises if executing/outcome_unknown, or returns None if not_found.
        """
        try:
            st = self.tx_status(idempotency_key=idem_key, timeout=5.0)
        except MachDiveError as tx_err:
            if tx_err.status_code == 404:
                return None
            raise MachDiveError(
                f"Ambiguous error on {path} ({orig_err}); tx_status check failed ({tx_err})",
                status_code=tx_err.status_code,
            ) from None
        tx = st.get("transaction") or {}
        state = str(tx.get("state") or "")
        if state in ("committed", "result_delivered") and isinstance(tx.get("result"), dict):
            return tx["result"]
        if state in ("executing", "prepared", "outcome_unknown", "finalization_failed"):
            raise MachDiveError(
                f"Ambiguous mutating request {path} ended in state={state} tx_id={tx.get('tx_id')}; refusing unsafe retry",
                payload=tx,
            )
        return None

    def _request(
        self,
        method: str,
        path: str,
        payload: Optional[Dict[str, Any]] = None,
        timeout: float = 15.0,
        token_override: Optional[str] = None,
        idempotency_key: Optional[str] = None,
    ) -> Dict[str, Any]:
        with self._lock:
            self.ensure_running()
            use_token = token_override if token_override is not None else self._token
        if not use_token:
            raise MachDiveError(
                f"Missing bearer token for role='{self.role}'"
                + (" (set MACHDIVE_ADMIN_TOKEN or pass token=)" if self.role == "admin" else "")
            )
        body: Optional[bytes] = None
        headers = {
            "Authorization": f"Bearer {use_token}",
            "Connection": "keep-alive",
        }
        if idempotency_key:
            headers["Idempotency-Key"] = str(idempotency_key)
        if payload is not None:
            body = json.dumps(payload).encode("utf-8")
            headers["Content-Type"] = "application/json"

        last_err: Optional[Exception] = None
        refreshed = False
        deadline = time.monotonic() + max(timeout, 15.0)
        for attempt in range(2):
            try:
                res, need_refresh, use_token = self._raw_http_once(
                    method, path, body, headers, timeout, use_token
                )
                if need_refresh:
                    if not refreshed and self.role != "admin" and token_override is None:
                        refreshed = True
                        try:
                            with self._lock:
                                self.refresh_session()
                                use_token = self._token
                            headers["Authorization"] = f"Bearer {use_token}"
                            continue
                        except Exception:
                            pass
                    raise MachDiveError(
                        f"HTTP 401 on {path}: Unauthorized",
                        status_code=401,
                    )
                assert res is not None
                return res
            except MachDiveError as exc:
                # Respect bounded Retry-After on 429 when caller gave an idempotency key or call is GET.
                if (
                    exc.status_code == 429
                    and attempt == 0
                    and exc.retry_after is not None
                    and (method.upper() == "GET" or bool(idempotency_key))
                    and time.monotonic() + min(exc.retry_after, 5.0) < deadline
                ):
                    time.sleep(max(0.05, min(exc.retry_after, 5.0)))
                    continue
                # H3: On 5xx without parsed JSON error body for mutating calls, check /tx/status first.
                if (
                    exc.status_code is not None
                    and exc.status_code >= 500
                    and exc.payload is None
                    and idempotency_key
                    and attempt == 0
                ):
                    recovered = self._reconcile_ambiguous_mutating(idempotency_key, exc, path)
                    if recovered is not None:
                        return recovered
                    continue
                raise
            except (TimeoutError, ConnectionResetError, BrokenPipeError, OSError) as exc:
                last_err = exc
                if idempotency_key and attempt == 0:
                    recovered = self._reconcile_ambiguous_mutating(idempotency_key, exc, path)
                    if recovered is not None:
                        return recovered
                if attempt == 0:
                    with self._lock:
                        if not (self._load_session() and self._health_ok()):
                            break
                        if token_override is None:
                            use_token = self._token
                    headers["Authorization"] = f"Bearer {use_token}"
                    continue
        err_text = str(last_err)
        if use_token and use_token in err_text:
            err_text = err_text.replace(use_token, "[REDACTED]")
        raise MachDiveError(f"Request {path} failed: {err_text}") from None

    def ws_live_url(self, frames: bool = True, fps: int = 30, mode: str = "stream") -> str:
        self.ensure_running()
        f_flag = "1" if frames else "0"
        return f"ws://127.0.0.1:{self._port}/ws/live?frames={f_flag}&fps={fps}&mode={mode}"

    def ws_auth_headers(self) -> Dict[str, str]:
        self.ensure_running()
        if not self._ipc_path:
            self._verify_tcp_whoami(timeout=3.0)
        return {"Authorization": f"Bearer {self._token}"}

    def create_ws_ticket(self) -> Dict[str, Any]:
        return self._request("POST", "/auth/ws-ticket", {})

    def rotate_session(self) -> Dict[str, Any]:
        res = self._request("POST", "/session/rotate", {})
        if self.role == "admin" and res.get("admin_token"):
            self._explicit_token = str(res["admin_token"])
            self._token = self._explicit_token
        else:
            self._explicit_token = None
        self._load_session()
        return res

    def revoke_session(self) -> Dict[str, Any]:
        return self._request("POST", "/session/revoke", {})

    def status(self) -> Dict[str, Any]:
        return self._request("GET", "/status")

    def audit(self, since_id: int = 0, limit: int = 50) -> Dict[str, Any]:
        return self._request("GET", f"/audit?since_id={since_id}&limit={limit}")

    def request_approval(
        self,
        steps: List[Dict[str, Any]],
        reason: str = "",
        ttl_secs: int = 60,
        idempotency_key: Optional[str] = None,
        target_process: Optional[str] = None,
        target_app: Optional[str] = None,
        verify_change: bool = False,
    ) -> Dict[str, Any]:
        idem = idempotency_key or str(uuid.uuid4())
        payload: Dict[str, Any] = {
            "steps": steps,
            "reason": reason,
            "ttl_secs": ttl_secs,
            "idempotency_key": idem,
            "verify_change": verify_change,
        }
        if target_process is not None:
            payload["target_process"] = target_process
        if target_app is not None:
            payload["target_app"] = target_app
        return self._request(
            "POST",
            "/approval/request",
            payload,
            idempotency_key=idem,
        )

    def pending_approvals(self) -> Dict[str, Any]:
        return self._request("GET", "/approval/pending")

    def decide_approval(
        self,
        request_id: str,
        approve: bool = True,
        idempotency_key: Optional[str] = None,
    ) -> Dict[str, Any]:
        idem = idempotency_key or str(uuid.uuid4())
        return self._request(
            "POST",
            "/approval/decide",
            {"request_id": request_id, "approve": approve, "idempotency_key": idem},
            idempotency_key=idem,
        )

    def approval_status(self, request_id: str) -> Dict[str, Any]:
        return self._request("GET", f"/approval/status?request_id={request_id}")

    def observe(
        self,
        mode: str = "foveal",
        scale: float = 0.55,
        quality: int = 78,
        include_elements: bool = False,
        app_filter: Optional[str] = None,
        filmstrip_frames: int = 4,
        filmstrip_seconds: float = 1.5,
        draw_grid: bool = True,
        region: Optional[Dict[str, int]] = None,
    ) -> Dict[str, Any]:
        payload: Dict[str, Any] = {
            "mode": mode,
            "scale": scale,
            "quality": quality,
            "include_elements": include_elements,
            "app_filter": app_filter,
            "filmstrip_frames": filmstrip_frames,
            "filmstrip_seconds": filmstrip_seconds,
            "draw_grid": draw_grid,
        }
        if region is not None:
            payload["region"] = region
        return self._request("POST", "/observe", payload)

    def watch(
        self,
        event: str = "settle",
        timeout_ms: int = 3000,
        quiet_ms: int = 90,
        region: Optional[Dict[str, int]] = None,
    ) -> Dict[str, Any]:
        return self._request(
            "POST",
            "/watch",
            {
                "event": event,
                "timeout_ms": timeout_ms,
                "quiet_ms": quiet_ms,
                "region": region,
            },
            timeout=(timeout_ms / 1000.0) + 5.0,
        )

    def reflex(
        self,
        trigger: Dict[str, Any],
        then_steps: List[Dict[str, Any]],
        timeout_ms: int = 5000,
        allow_destructive: bool = False,
        max_fires: int = 1,
        return_observation: bool = False,
        idempotency_key: Optional[str] = None,
    ) -> Dict[str, Any]:
        idem_key = idempotency_key or str(uuid.uuid4())
        return self._request(
            "POST",
            "/reflex",
            {
                "trigger": trigger,
                "then_steps": then_steps,
                "timeout_ms": timeout_ms,
                "allow_destructive": allow_destructive,
                "max_fires": max_fires,
                "return_observation": return_observation,
                "idempotency_key": idem_key,
            },
            timeout=(timeout_ms / 1000.0) + 10.0,
            idempotency_key=idem_key,
        )

    def events(self, since_id: int = 0, limit: int = 40) -> Dict[str, Any]:
        return self._request("GET", f"/events?since_id={since_id}&limit={limit}")

    def act(
        self,
        steps: List[Dict[str, Any]],
        verify_change: bool = False,
        allow_destructive: bool = False,
        approval_token: Optional[str] = None,
        settle_after: bool = False,
        settle_quiet_ms: int = 90,
        return_observation: bool = False,
        idempotency_key: Optional[str] = None,
        target_process: Optional[str] = None,
        target_app: Optional[str] = None,
    ) -> Dict[str, Any]:
        idem = idempotency_key or str(uuid.uuid4())
        payload: Dict[str, Any] = {
            "steps": steps,
            "verify_change": verify_change,
            "allow_destructive": allow_destructive,
            "settle_after": settle_after,
            "settle_quiet_ms": settle_quiet_ms,
            "return_observation": return_observation,
            "idempotency_key": idem,
        }
        if approval_token is not None:
            payload["approval_token"] = approval_token
        if target_process is not None:
            payload["target_process"] = target_process
        if target_app is not None:
            payload["target_app"] = target_app
        return self._request("POST", "/act", payload, timeout=30.0, idempotency_key=idem)

    def clip(
        self,
        seconds: float = 2.0,
        fps: int = 30,
        out_path: Optional[str] = None,
        idempotency_key: Optional[str] = None,
    ) -> Dict[str, Any]:
        idem = idempotency_key or str(uuid.uuid4())
        return self._request(
            "POST",
            "/clip",
            {"seconds": seconds, "fps": fps, "out_path": out_path, "idempotency_key": idem},
            timeout=30.0,
            idempotency_key=idem,
        )

    def windows(self) -> Dict[str, Any]:
        return self._request("GET", "/windows")

    def elements(self, app: Optional[str] = None) -> Dict[str, Any]:
        q = f"?{urlencode({'app': app})}" if app else ""
        return self._request("GET", f"/elements{q}")

    def hud(self, action: str, idempotency_key: Optional[str] = None, **kwargs: Any) -> Dict[str, Any]:
        idem = idempotency_key or str(uuid.uuid4())
        return self._request(
            "POST",
            "/hud",
            {"action": action, "idempotency_key": idem, **kwargs},
            idempotency_key=idem,
        )

    def safety(
        self,
        action: str = "status",
        blocklist: Optional[List[str]] = None,
        allowlist: Optional[List[str]] = None,
        privacy_mode: Optional[str] = None,
        idempotency_key: Optional[str] = None,
    ) -> Dict[str, Any]:
        payload: Dict[str, Any] = {"action": action}
        if blocklist is not None:
            payload["blocklist"] = blocklist
        if allowlist is not None:
            payload["allowlist"] = allowlist
        if privacy_mode is not None:
            payload["privacy_mode"] = privacy_mode
        idem: Optional[str] = None
        if action != "status":
            idem = idempotency_key or str(uuid.uuid4())
            payload["idempotency_key"] = idem
        return self._request("POST", "/safety", payload, idempotency_key=idem)

    def reconcile_audit(
        self,
        tx_id: str,
        confirmed_outcome: str,
        note: str = "",
    ) -> Dict[str, Any]:
        """Admin-only explicit reconciliation of an unresolved strict-audit WAL transaction."""
        return self._request(
            "POST",
            "/audit/reconcile",
            {"tx_id": tx_id, "confirmed_outcome": confirmed_outcome, "note": note},
        )

    def voice_tool_call(
        self,
        name: str,
        arguments: Optional[Dict[str, Any]] = None,
        call_id: Optional[str] = None,
        idempotency_key: Optional[str] = None,
        timeout: float = 15.0,
    ) -> Dict[str, Any]:
        """Executes a validated voice provider tool call through MachDive's Operator-capped router."""
        idem = idempotency_key or call_id or str(uuid.uuid4())
        payload: Dict[str, Any] = {"name": name, "arguments": arguments or {}, "idempotency_key": idem}
        if call_id is not None:
            payload["call_id"] = call_id
        return self._request("POST", "/voice/tool-call", payload, timeout=timeout, idempotency_key=idem)

    def tx_status(
        self,
        tx_id: Optional[str] = None,
        idempotency_key: Optional[str] = None,
        timeout: float = 5.0,
    ) -> Dict[str, Any]:
        """Queries explicit action/tool transaction lifecycle state (F-07, F-13)."""
        params: Dict[str, str] = {}
        if tx_id is not None:
            params["tx_id"] = tx_id
        if idempotency_key is not None:
            params["idempotency_key"] = idempotency_key
        qs = urlencode(params)
        return self._request("GET", f"/tx/status?{qs}", timeout=timeout)

    def report_voice_health(self, health: Dict[str, Any], timeout: float = 5.0) -> Dict[str, Any]:
        """Posts sanitized bridge/audio/provider health telemetry to MachDive status (F-15)."""
        return self._request("POST", "/voice/health", health, timeout=timeout)

    def record_voice_turn(
        self,
        speaker: str,
        text: str,
        mode: str = "voice",
        intent: Optional[str] = None,
        requires_approval: bool = False,
        approval_request_id: Optional[str] = None,
        executed_steps: Optional[int] = None,
    ) -> Dict[str, Any]:
        """Records a provider-transcribed turn into MachDive's unified ConversationStore."""
        payload: Dict[str, Any] = {
            "speaker": speaker,
            "mode": mode,
            "text": text,
            "requires_approval": requires_approval,
        }
        if intent is not None:
            payload["intent"] = intent
        if approval_request_id is not None:
            payload["approval_request_id"] = approval_request_id
        if executed_steps is not None:
            payload["executed_steps"] = executed_steps
        return self._request("POST", "/voice/turn", payload)

    def create_provider_ephemeral(
        self,
        provider: str,
        model: Optional[str] = None,
        voice: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Mints a short-lived ephemeral token for OpenAI Realtime GA or Gemini Live."""
        payload: Dict[str, Any] = {"provider": provider}
        if model is not None:
            payload["model"] = model
        if voice is not None:
            payload["voice"] = voice
        return self._request("POST", "/voice/provider/ephemeral", payload)

    def interact(
        self,
        text: str,
        mode: str = "typed",
        execute: bool = True,
        observe_context: bool = True,
        approval_token: Optional[str] = None,
        idempotency_key: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Unified typed or voice conversational turn sharing the same session and safety engine."""
        idem = idempotency_key or str(uuid.uuid4())
        payload: Dict[str, Any] = {
            "text": text,
            "mode": mode,
            "execute": execute,
            "observe_context": observe_context,
            "idempotency_key": idem,
        }
        if approval_token is not None:
            payload["approval_token"] = approval_token
        return self._request("POST", "/interact", payload, idempotency_key=idem)

    def conversation(self, since_id: int = 0, limit: int = 50) -> Dict[str, Any]:
        return self._request("GET", f"/conversation?since_id={int(since_id)}&limit={int(limit)}")

    def voice_status(self) -> Dict[str, Any]:
        return self._request("GET", "/voice/status")

    def voice_config(
        self,
        tts_enabled: Optional[bool] = None,
        barge_in_enabled: Optional[bool] = None,
        language: Optional[str] = None,
        speech_rate: Optional[float] = None,
    ) -> Dict[str, Any]:
        payload: Dict[str, Any] = {}
        if tts_enabled is not None:
            payload["tts_enabled"] = tts_enabled
        if barge_in_enabled is not None:
            payload["barge_in_enabled"] = barge_in_enabled
        if language is not None:
            payload["language"] = language
        if speech_rate is not None:
            payload["speech_rate"] = speech_rate
        return self._request("POST", "/voice/config", payload)

    def stop(self) -> Dict[str, Any]:
        if not (self._load_session() and self._health_ok()):
            self._close_conn()
            if self._proc is not None and self._proc.poll() is None:
                self._proc.terminate()
                try:
                    self._proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    self._proc.kill()
            return {"ok": True, "message": "not running"}
        admin_tok = self._explicit_token or os.environ.get("MACHDIVE_ADMIN_TOKEN")
        try:
            res = self._request("POST", "/stop", {}, token_override=admin_tok)
            self._close_conn()
            return res
        except MachDiveError:
            self._close_conn()
            return {"ok": True, "stopping": True}
        finally:
            if self._proc is not None and self._proc.poll() is None:
                try:
                    self._proc.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    self._proc.terminate()


class AsyncMachDiveClient:
    """Zero-dependency asyncio HTTP/1.1 keep-alive (TCP_NODELAY) client for MachDive voice bridges.

    Avoids blocking the asyncio event loop on tool dispatch or transcript writes (F-03, F-06).
    Wraps a `MachDiveClient` to reuse session discovery, role tokens, and startup logic.
    """

    def __init__(self, sync_client: MachDiveClient, max_pool: int = 8) -> None:
        self._sync = sync_client
        self._max_pool = max(1, max_pool)
        self._pool: asyncio.Queue[tuple[asyncio.StreamReader, asyncio.StreamWriter]] = asyncio.Queue(
            maxsize=self._max_pool
        )
        self._closed = False

    async def _acquire(self) -> tuple[asyncio.StreamReader, asyncio.StreamWriter, int]:
        port = self._sync._port
        if not port:
            await asyncio.to_thread(self._sync.ensure_running)
            port = self._sync._port
        if not port:
            raise MachDiveError("MachDive daemon port is unavailable")
        while not self._pool.empty():
            reader, writer = self._pool.get_nowait()
            if not writer.is_closing() and not reader.at_eof():
                return reader, writer, port
            try:
                writer.close()
            except Exception:
                pass
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        sock = writer.get_extra_info("socket")
        if sock is not None:
            try:
                sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            except OSError:
                pass
        return reader, writer, port

    def _release(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter, keep: bool) -> None:
        if keep and not self._closed and not writer.is_closing() and not reader.at_eof():
            try:
                self._pool.put_nowait((reader, writer))
                return
            except asyncio.QueueFull:
                pass
        try:
            writer.close()
        except Exception:
            pass

    async def _read_chunked(self, reader: asyncio.StreamReader) -> bytes:
        chunks: List[bytes] = []
        while True:
            size_line = await reader.readline()
            if not size_line:
                break
            size_str = size_line.split(b";", 1)[0].strip()
            size = int(size_str, 16)
            if size == 0:
                while True:
                    trailer = await reader.readline()
                    if not trailer or trailer in (b"\r\n", b"\n"):
                        break
                break
            chunks.append(await reader.readexactly(size))
            await reader.readexactly(2)
        return b"".join(chunks)

    async def request(
        self,
        method: str,
        path: str,
        payload: Optional[Dict[str, Any]] = None,
        timeout: float = 10.0,
        idempotency_key: Optional[str] = None,
    ) -> Dict[str, Any]:
        if os.name == "nt" and self._sync._port and self._sync._ipc_disabled_port != self._sync._port:
            return await asyncio.wait_for(
                asyncio.to_thread(
                    self._sync._request,
                    method,
                    path,
                    payload,
                    timeout,
                    None,
                    idempotency_key,
                ),
                timeout=timeout,
            )
        if not self._sync._port or not self._sync._token:
            await asyncio.to_thread(self._sync.ensure_running)
        if os.name == "nt" and self._sync._port and self._sync._ipc_disabled_port != self._sync._port:
            return await asyncio.wait_for(
                asyncio.to_thread(
                    self._sync._request,
                    method,
                    path,
                    payload,
                    timeout,
                    None,
                    idempotency_key,
                ),
                timeout=timeout,
            )
        # H1: Verify TCP loopback server identity before sending bearer credentials.
        await asyncio.to_thread(self._sync._verify_tcp_whoami, min(timeout, 3.0))
        token = self._sync._token
        if not token:
            raise MachDiveError(f"Missing bearer token for role='{self._sync.role}'")

        _validate_http_token(method, "method")
        _validate_http_token(path, "path")
        body_bytes = json.dumps(payload).encode("utf-8") if payload is not None else b""

        async def _do_once(use_tok: str) -> tuple[int, Dict[str, str], bytes]:
            _validate_http_token(use_tok, "authorization token")
            reader, writer, port = await self._acquire()
            keep = False
            try:
                hdr_lines = [
                    f"{method} {path} HTTP/1.1",
                    f"Host: 127.0.0.1:{port}",
                    f"Authorization: Bearer {use_tok}",
                    "Connection: keep-alive",
                ]
                if idempotency_key:
                    _validate_http_token(str(idempotency_key), "idempotency-key")
                    hdr_lines.append(f"Idempotency-Key: {idempotency_key}")
                if payload is not None:
                    hdr_lines.append("Content-Type: application/json")
                    hdr_lines.append(f"Content-Length: {len(body_bytes)}")
                raw_req = ("\r\n".join(hdr_lines) + "\r\n\r\n").encode("ascii") + body_bytes
                writer.write(raw_req)
                await writer.drain()

                status_line = await reader.readline()
                if not status_line:
                    raise MachDiveError(f"Empty HTTP response on {path}")
                parts = status_line.decode("ascii", "replace").strip().split(" ", 2)
                status = int(parts[1]) if len(parts) >= 2 else 500
                resp_headers: Dict[str, str] = {}
                header_bytes = len(status_line)
                while True:
                    line = await reader.readline()
                    header_bytes += len(line)
                    if header_bytes > 65536:
                        raise MachDiveError(f"Response headers exceeded 64 KB on {path}")
                    if not line or line in (b"\r\n", b"\n"):
                        break
                    decoded = line.decode("latin-1").strip()
                    if ":" in decoded:
                        k, v = decoded.split(":", 1)
                        resp_headers[k.strip().lower()] = v.strip()

                if method.upper() == "HEAD" or status in (204, 304):
                    raw_body = b""
                elif "chunked" in resp_headers.get("transfer-encoding", "").lower():
                    raw_body = await self._read_chunked(reader)
                elif "content-length" in resp_headers:
                    cl = int(resp_headers["content-length"])
                    raw_body = await reader.readexactly(cl) if cl > 0 else b""
                else:
                    raw_body = await reader.read()
                    keep = False

                conn_hdr = resp_headers.get("connection", "").lower()
                keep = (
                    "close" not in conn_hdr
                    and status < 500
                    and (
                        "content-length" in resp_headers
                        or "chunked" in resp_headers.get("transfer-encoding", "").lower()
                        or status in (204, 304)
                    )
                )
                return status, resp_headers, raw_body
            finally:
                self._release(reader, writer, keep)

        status, resp_headers, raw_body = await asyncio.wait_for(_do_once(token), timeout=timeout)
        if status == 401 and self._sync.role != "admin":
            try:
                await asyncio.to_thread(self._sync.refresh_session)
                token = self._sync._token or token
                status, resp_headers, raw_body = await asyncio.wait_for(_do_once(token), timeout=timeout)
            except Exception:
                pass

        if status >= 400:
            msg = raw_body.decode("utf-8", errors="replace")
            if token and token in msg:
                msg = msg.replace(token, "[REDACTED]")
            parsed_payload: Optional[Dict[str, Any]] = None
            try:
                p = json.loads(msg)
                if isinstance(p, dict):
                    parsed_payload = p
            except Exception:
                pass
            retry_after: Optional[float] = None
            ra = resp_headers.get("retry-after")
            if ra:
                try:
                    retry_after = float(ra)
                except ValueError:
                    retry_after = None
            elif parsed_payload and parsed_payload.get("retry_after_secs") is not None:
                try:
                    retry_after = float(parsed_payload["retry_after_secs"])
                except (TypeError, ValueError):
                    retry_after = None
            raise MachDiveError(
                f"HTTP {status} on {path}: {msg}",
                status_code=status,
                retry_after=retry_after,
                payload=parsed_payload,
            )
        return json.loads(raw_body.decode("utf-8"))

    async def voice_tool_call(
        self,
        name: str,
        arguments: Optional[Dict[str, Any]] = None,
        call_id: Optional[str] = None,
        idempotency_key: Optional[str] = None,
        timeout: float = 10.0,
    ) -> Dict[str, Any]:
        idem = idempotency_key or call_id or str(uuid.uuid4())
        payload: Dict[str, Any] = {
            "name": name,
            "arguments": arguments or {},
            "idempotency_key": idem,
        }
        if call_id is not None:
            payload["call_id"] = call_id
        return await self.request(
            "POST",
            "/voice/tool-call",
            payload,
            timeout=timeout,
            idempotency_key=idem,
        )

    async def record_voice_turn(
        self,
        speaker: str,
        text: str,
        mode: str = "voice",
        intent: Optional[str] = None,
        timeout: float = 5.0,
    ) -> Dict[str, Any]:
        payload: Dict[str, Any] = {
            "speaker": speaker,
            "mode": mode,
            "text": text,
            "requires_approval": False,
        }
        if intent is not None:
            payload["intent"] = intent
        return await self.request("POST", "/voice/turn", payload, timeout=timeout)

    async def tx_status(
        self,
        tx_id: Optional[str] = None,
        idempotency_key: Optional[str] = None,
        timeout: float = 3.0,
    ) -> Dict[str, Any]:
        params: Dict[str, str] = {}
        if tx_id is not None:
            params["tx_id"] = tx_id
        if idempotency_key is not None:
            params["idempotency_key"] = idempotency_key
        return await self.request("GET", f"/tx/status?{urlencode(params)}", timeout=timeout)

    async def report_voice_health(self, health: Dict[str, Any], timeout: float = 3.0) -> Dict[str, Any]:
        return await self.request("POST", "/voice/health", health, timeout=timeout)

    async def close(self) -> None:
        self._closed = True
        while not self._pool.empty():
            try:
                _, writer = self._pool.get_nowait()
                writer.close()
            except Exception:
                pass
