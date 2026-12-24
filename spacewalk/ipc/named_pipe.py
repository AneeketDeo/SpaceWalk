"""Windows Named Pipe server & client restricted strictly to the current user's SID."""

from __future__ import annotations

import ctypes
import ctypes.wintypes as wintypes
import json
import struct
import sys
import threading
from collections.abc import Callable
from typing import Any


_TOKEN_QUERY = 0x0008
_TOKEN_USER = 1
_SDDL_REVISION_1 = 1

_PIPE_ACCESS_DUPLEX = 0x00000003
_PIPE_TYPE_BYTE = 0x00000000
_PIPE_READMODE_BYTE = 0x00000000
_PIPE_WAIT = 0x00000000
_PIPE_REJECT_REMOTE_CLIENTS = 0x00000008
_PIPE_UNLIMITED_INSTANCES = 255

_GENERIC_READ = 0x80000000
_GENERIC_WRITE = 0x40000000
_OPEN_EXISTING = 3
_INVALID_HANDLE_VALUE = wintypes.HANDLE(-1).value
_ERROR_PIPE_CONNECTED = 535
_ERROR_PIPE_BUSY = 231
_ERROR_FILE_NOT_FOUND = 2

# Chrome Native Messaging enforces a 1 MB limit from host -> extension
MAX_HOST_TO_EXT_BYTES = 1024 * 1024


class _SID_AND_ATTRIBUTES(ctypes.Structure):
    _fields_ = [("Sid", ctypes.c_void_p), ("Attributes", wintypes.DWORD)]


class _TOKEN_USER_STRUCT(ctypes.Structure):
    _fields_ = [("User", _SID_AND_ATTRIBUTES)]


class _SECURITY_ATTRIBUTES(ctypes.Structure):
    _fields_ = [
        ("nLength", wintypes.DWORD),
        ("lpSecurityDescriptor", ctypes.c_void_p),
        ("bInheritHandle", wintypes.BOOL),
    ]


def _win32_apis():
    """Return kernel32 and advapi32 with explicit 64-bit HANDLE argtypes/restypes."""
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)

    kernel32.GetCurrentProcess.argtypes = []
    kernel32.GetCurrentProcess.restype = wintypes.HANDLE

    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle.restype = wintypes.BOOL

    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.LocalFree.restype = ctypes.c_void_p

    kernel32.CreateNamedPipeW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.c_void_p,
    ]
    kernel32.CreateNamedPipeW.restype = wintypes.HANDLE

    kernel32.ConnectNamedPipe.argtypes = [wintypes.HANDLE, ctypes.c_void_p]
    kernel32.ConnectNamedPipe.restype = wintypes.BOOL

    kernel32.DisconnectNamedPipe.argtypes = [wintypes.HANDLE]
    kernel32.DisconnectNamedPipe.restype = wintypes.BOOL

    kernel32.FlushFileBuffers.argtypes = [wintypes.HANDLE]
    kernel32.FlushFileBuffers.restype = wintypes.BOOL

    kernel32.CreateFileW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.c_void_p,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.HANDLE,
    ]
    kernel32.CreateFileW.restype = wintypes.HANDLE

    kernel32.WaitNamedPipeW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD]
    kernel32.WaitNamedPipeW.restype = wintypes.BOOL

    kernel32.ReadFile.argtypes = [
        wintypes.HANDLE,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
        ctypes.c_void_p,
    ]
    kernel32.ReadFile.restype = wintypes.BOOL

    kernel32.WriteFile.argtypes = [
        wintypes.HANDLE,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
        ctypes.c_void_p,
    ]
    kernel32.WriteFile.restype = wintypes.BOOL

    advapi32.OpenProcessToken.argtypes = [
        wintypes.HANDLE,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.HANDLE),
    ]
    advapi32.OpenProcessToken.restype = wintypes.BOOL

    advapi32.GetTokenInformation.argtypes = [
        wintypes.HANDLE,
        wintypes.DWORD,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
    ]
    advapi32.GetTokenInformation.restype = wintypes.BOOL

    advapi32.ConvertSidToStringSidW.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(wintypes.LPWSTR),
    ]
    advapi32.ConvertSidToStringSidW.restype = wintypes.BOOL

    advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(wintypes.ULONG),
    ]
    advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = wintypes.BOOL

    return kernel32, advapi32


def get_current_user_sid() -> str:
    """Return the current Windows user's SID string (e.g., S-1-5-21-...)."""
    if sys.platform != "win32":
        return "non-win32"

    kernel32, advapi32 = _win32_apis()

    htoken = wintypes.HANDLE()
    hproc = kernel32.GetCurrentProcess()
    if not advapi32.OpenProcessToken(hproc, _TOKEN_QUERY, ctypes.byref(htoken)):
        raise OSError(f"OpenProcessToken failed: {ctypes.get_last_error()}")

    try:
        needed = wintypes.DWORD(0)
        advapi32.GetTokenInformation(htoken, _TOKEN_USER, None, 0, ctypes.byref(needed))
        buf = ctypes.create_string_buffer(needed.value)
        if not advapi32.GetTokenInformation(
            htoken, _TOKEN_USER, buf, needed.value, ctypes.byref(needed)
        ):
            raise OSError(f"GetTokenInformation failed: {ctypes.get_last_error()}")

        token_user = ctypes.cast(buf, ctypes.POINTER(_TOKEN_USER_STRUCT)).contents
        sid_str_ptr = wintypes.LPWSTR()
        if not advapi32.ConvertSidToStringSidW(token_user.User.Sid, ctypes.byref(sid_str_ptr)):
            raise OSError(f"ConvertSidToStringSidW failed: {ctypes.get_last_error()}")
        try:
            return str(sid_str_ptr.value)
        finally:
            kernel32.LocalFree(sid_str_ptr)
    finally:
        kernel32.CloseHandle(htoken)


def build_user_only_sddl(user_sid: str) -> str:
    """Build a Protected DACL granting Generic All exclusively to the current user's SID."""
    return f"D:P(A;;GA;;;{user_sid})"


def default_pipe_name(suffix: str = "") -> str:
    """Return a per-user Windows named pipe path."""
    sid = get_current_user_sid()
    extra = f"-{suffix}" if suffix else ""
    return rf"\\.\pipe\spacewalk-{sid}{extra}"


def _read_exact(handle: int, n: int) -> bytes:
    kernel32, _ = _win32_apis()
    chunks = bytearray()
    while len(chunks) < n:
        remaining = n - len(chunks)
        buf = ctypes.create_string_buffer(remaining)
        read_bytes = wintypes.DWORD(0)
        ok = kernel32.ReadFile(handle, buf, remaining, ctypes.byref(read_bytes), None)
        if not ok or read_bytes.value == 0:
            raise EOFError("Named pipe closed while reading")
        chunks.extend(buf.raw[: read_bytes.value])
    return bytes(chunks)


def _write_all(handle: int, data: bytes) -> None:
    kernel32, _ = _win32_apis()
    view = memoryview(data)
    written_total = 0
    while written_total < len(data):
        chunk = bytes(view[written_total:])
        written = wintypes.DWORD(0)
        ok = kernel32.WriteFile(handle, chunk, len(chunk), ctypes.byref(written), None)
        if not ok:
            raise OSError(f"WriteFile failed: {ctypes.get_last_error()}")
        written_total += written.value


def send_framed_json(handle: int, payload: dict[str, Any], *, max_bytes: int = MAX_HOST_TO_EXT_BYTES) -> None:
    raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    if len(raw) > max_bytes:
        raise ValueError(f"Message size {len(raw)} exceeds limit {max_bytes} bytes")
    _write_all(handle, struct.pack("<I", len(raw)) + raw)


def recv_framed_json(handle: int, *, max_bytes: int = 64 * 1024 * 1024) -> dict[str, Any]:
    header = _read_exact(handle, 4)
    (length,) = struct.unpack("<I", header)
    if length > max_bytes:
        raise ValueError(f"Incoming message size {length} exceeds limit {max_bytes}")
    raw = _read_exact(handle, length)
    return json.loads(raw.decode("utf-8"))


class NamedPipeServer:
    """Windows Named Pipe server with a strict current-user-only SDDL DACL."""

    def __init__(
        self,
        handler: Callable[[dict[str, Any]], dict[str, Any]],
        pipe_name: str | None = None,
    ) -> None:
        self.pipe_name = pipe_name or default_pipe_name()
        self.user_sid = get_current_user_sid()
        self.sddl = build_user_only_sddl(self.user_sid)
        self._handler = handler
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._ready = threading.Event()

    def _create_pipe_instance(self) -> int:
        kernel32, advapi32 = _win32_apis()

        sd_ptr = ctypes.c_void_p()
        if not advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW(
            self.sddl, _SDDL_REVISION_1, ctypes.byref(sd_ptr), None
        ):
            raise OSError(f"ConvertStringSecurityDescriptor failed: {ctypes.get_last_error()}")

        try:
            sa = _SECURITY_ATTRIBUTES(
                nLength=ctypes.sizeof(_SECURITY_ATTRIBUTES),
                lpSecurityDescriptor=sd_ptr,
                bInheritHandle=False,
            )
            handle = kernel32.CreateNamedPipeW(
                self.pipe_name,
                _PIPE_ACCESS_DUPLEX,
                _PIPE_TYPE_BYTE | _PIPE_READMODE_BYTE | _PIPE_WAIT | _PIPE_REJECT_REMOTE_CLIENTS,
                _PIPE_UNLIMITED_INSTANCES,
                65536,
                65536,
                0,
                ctypes.byref(sa),
            )
            if handle == _INVALID_HANDLE_VALUE:
                raise OSError(f"CreateNamedPipeW failed: {ctypes.get_last_error()}")
            return int(handle)
        finally:
            kernel32.LocalFree(sd_ptr)

    def start(self, timeout_sec: float = 2.0) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop_event.clear()
        self._ready.clear()
        self._thread = threading.Thread(target=self._serve_loop, name="spacewalk-pipe", daemon=True)
        self._thread.start()
        self._ready.wait(timeout=timeout_sec)

    def _serve_loop(self) -> None:
        kernel32, _ = _win32_apis()
        handle = self._create_pipe_instance()
        self._ready.set()
        try:
            while not self._stop_event.is_set():
                connected = bool(kernel32.ConnectNamedPipe(handle, None)) or (
                    ctypes.get_last_error() == _ERROR_PIPE_CONNECTED
                )
                if not connected or self._stop_event.is_set():
                    kernel32.DisconnectNamedPipe(handle)
                    continue

                try:
                    while not self._stop_event.is_set():
                        req = recv_framed_json(handle)
                        if req.get("_control") == "shutdown":
                            send_framed_json(handle, {"ok": True})
                            break
                        resp = self._handler(req)
                        send_framed_json(handle, resp)
                except EOFError:
                    pass
                except Exception as exc:
                    try:
                        send_framed_json(handle, {"ok": False, "error": str(exc)})
                    except Exception:
                        pass
                finally:
                    kernel32.FlushFileBuffers(handle)
                    kernel32.DisconnectNamedPipe(handle)
        finally:
            kernel32.CloseHandle(handle)

    def stop(self) -> None:
        self._stop_event.set()
        # Wake blocking ConnectNamedPipe with a quick local control connection
        try:
            NamedPipeClient(self.pipe_name).request({"_control": "shutdown"})
        except Exception:
            pass
        if self._thread is not None and self._thread.is_alive():
            self._thread.join(timeout=2.0)
        self._thread = None


class NamedPipeClient:
    """Client for Spacewalk's user-restricted Windows Named Pipe."""

    def __init__(self, pipe_name: str | None = None) -> None:
        self.pipe_name = pipe_name or default_pipe_name()

    def request(self, payload: dict[str, Any], *, timeout_ms: int = 3000) -> dict[str, Any]:
        kernel32, _ = _win32_apis()
        import time

        deadline = time.monotonic() + (timeout_ms / 1000.0)
        handle = _INVALID_HANDLE_VALUE
        while True:
            handle = kernel32.CreateFileW(
                self.pipe_name,
                _GENERIC_READ | _GENERIC_WRITE,
                0,
                None,
                _OPEN_EXISTING,
                0,
                None,
            )
            if handle != _INVALID_HANDLE_VALUE:
                break
            err = ctypes.get_last_error()
            if err == _ERROR_PIPE_BUSY and time.monotonic() < deadline:
                kernel32.WaitNamedPipeW(self.pipe_name, 250)
                continue
            raise OSError(f"CreateFileW failed for {self.pipe_name}: {err}")
        try:
            send_framed_json(int(handle), payload)
            return recv_framed_json(int(handle))
        finally:
            kernel32.CloseHandle(handle)
