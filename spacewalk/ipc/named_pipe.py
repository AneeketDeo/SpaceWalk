"""Cross-platform user-restricted IPC server & client.

- Windows: Named Pipe restricted strictly to the current user's SID via SDDL DACL.
- macOS / POSIX: Unix Domain Socket (AF_UNIX) in a 0700 per-user directory with 0600 permissions.
"""

from __future__ import annotations

import ctypes
import json
import os
import socket
import struct
import sys
import tempfile
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

if sys.platform == "win32":
    import ctypes.wintypes as wintypes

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

# Chrome Native Messaging enforces a 1 MB limit from host -> extension
MAX_HOST_TO_EXT_BYTES = 1024 * 1024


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
    """Return the current user's security identifier (Windows SID or POSIX uid-<uid>)."""
    if sys.platform != "win32":
        return f"uid-{os.getuid()}"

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
    """Return a per-user IPC endpoint path (Windows named pipe or POSIX Unix domain socket)."""
    sid = get_current_user_sid()
    extra = f"-{suffix}" if suffix else ""
    if sys.platform == "win32":
        return rf"\\.\pipe\spacewalk-{sid}{extra}"
    # Keep Unix socket path short (< 104 bytes on macOS) inside a 0700 per-user directory in /tmp
    sock_dir = Path("/tmp") / f"sw-{os.getuid()}"
    sock_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    try:
        os.chmod(sock_dir, 0o700)
    except OSError:
        pass
    return str(sock_dir / f"spacewalk{extra}.sock")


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


def _sock_read_exact(conn: socket.socket, n: int) -> bytes:
    chunks = bytearray()
    while len(chunks) < n:
        chunk = conn.recv(n - len(chunks))
        if not chunk:
            raise EOFError("Unix socket closed while reading")
        chunks.extend(chunk)
    return bytes(chunks)


def _send_framed_socket(
    conn: socket.socket, payload: dict[str, Any], *, max_bytes: int = MAX_HOST_TO_EXT_BYTES
) -> None:
    raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    if len(raw) > max_bytes:
        raise ValueError(f"Message size {len(raw)} exceeds limit {max_bytes} bytes")
    conn.sendall(struct.pack("<I", len(raw)) + raw)


def _recv_framed_socket(
    conn: socket.socket, *, max_bytes: int = 64 * 1024 * 1024
) -> dict[str, Any]:
    header = _sock_read_exact(conn, 4)
    (length,) = struct.unpack("<I", header)
    if length > max_bytes:
        raise ValueError(f"Incoming message size {length} exceeds limit {max_bytes}")
    raw = _sock_read_exact(conn, length)
    return json.loads(raw.decode("utf-8"))


def send_framed_json(
    handle: int | socket.socket, payload: dict[str, Any], *, max_bytes: int = MAX_HOST_TO_EXT_BYTES
) -> None:
    if isinstance(handle, socket.socket):
        _send_framed_socket(handle, payload, max_bytes=max_bytes)
        return
    raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    if len(raw) > max_bytes:
        raise ValueError(f"Message size {len(raw)} exceeds limit {max_bytes} bytes")
    _write_all(handle, struct.pack("<I", len(raw)) + raw)


def recv_framed_json(
    handle: int | socket.socket, *, max_bytes: int = 64 * 1024 * 1024
) -> dict[str, Any]:
    if isinstance(handle, socket.socket):
        return _recv_framed_socket(handle, max_bytes=max_bytes)
    header = _read_exact(handle, 4)
    (length,) = struct.unpack("<I", header)
    if length > max_bytes:
        raise ValueError(f"Incoming message size {length} exceeds limit {max_bytes}")
    raw = _read_exact(handle, length)
    return json.loads(raw.decode("utf-8"))


class NamedPipeServer:
    """User-restricted IPC server (Windows Named Pipe with SDDL DACL, or POSIX 0600 Unix socket)."""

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
        self._unix_sock: socket.socket | None = None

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
        target = self._serve_loop_win32 if sys.platform == "win32" else self._serve_loop_unix
        self._thread = threading.Thread(target=target, name="spacewalk-pipe", daemon=True)
        self._thread.start()
        self._ready.wait(timeout=timeout_sec)

    def _serve_loop_win32(self) -> None:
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

    def _serve_loop_unix(self) -> None:
        sock_path = Path(self.pipe_name)
        sock_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        try:
            os.chmod(sock_path.parent, 0o700)
        except OSError:
            pass
        if sock_path.exists():
            try:
                sock_path.unlink()
            except OSError:
                pass

        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._unix_sock = srv
        try:
            srv.bind(str(sock_path))
            os.chmod(sock_path, 0o600)
            srv.listen(16)
            srv.settimeout(0.5)
            self._ready.set()

            while not self._stop_event.is_set():
                try:
                    conn, _ = srv.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break

                with conn:
                    conn.settimeout(15.0)
                    try:
                        while not self._stop_event.is_set():
                            req = _recv_framed_socket(conn)
                            if req.get("_control") == "shutdown":
                                _send_framed_socket(conn, {"ok": True})
                                break
                            resp = self._handler(req)
                            _send_framed_socket(conn, resp)
                    except EOFError:
                        pass
                    except Exception as exc:
                        try:
                            _send_framed_socket(conn, {"ok": False, "error": str(exc)})
                        except Exception:
                            pass
        finally:
            try:
                srv.close()
            except Exception:
                pass
            self._unix_sock = None
            try:
                if sock_path.exists():
                    sock_path.unlink()
            except OSError:
                pass

    def stop(self) -> None:
        self._stop_event.set()
        # Wake blocking accept / ConnectNamedPipe with a quick local control connection
        try:
            NamedPipeClient(self.pipe_name).request({"_control": "shutdown"}, timeout_ms=500)
        except Exception:
            pass
        if self._unix_sock is not None:
            try:
                self._unix_sock.close()
            except Exception:
                pass
        if self._thread is not None and self._thread.is_alive():
            self._thread.join(timeout=2.0)
        self._thread = None


class NamedPipeClient:
    """Client for Spacewalk's user-restricted IPC (Windows Named Pipe or POSIX Unix socket)."""

    def __init__(self, pipe_name: str | None = None) -> None:
        self.pipe_name = pipe_name or default_pipe_name()

    def request(self, payload: dict[str, Any], *, timeout_ms: int = 3000) -> dict[str, Any]:
        if sys.platform != "win32":
            return self._request_unix(payload, timeout_ms=timeout_ms)
        return self._request_win32(payload, timeout_ms=timeout_ms)

    def _request_unix(self, payload: dict[str, Any], *, timeout_ms: int = 3000) -> dict[str, Any]:
        timeout_sec = max(0.2, timeout_ms / 1000.0)
        deadline = time.monotonic() + timeout_sec
        last_exc: Exception | None = None
        while True:
            sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            try:
                sock.settimeout(timeout_sec)
                sock.connect(self.pipe_name)
                _send_framed_socket(sock, payload)
                return _recv_framed_socket(sock)
            except OSError as exc:
                last_exc = exc
                sock.close()
                if time.monotonic() < deadline:
                    time.sleep(0.05)
                    continue
                raise OSError(f"Unix socket connect failed for {self.pipe_name}: {last_exc}") from exc
            finally:
                try:
                    sock.close()
                except Exception:
                    pass

    def _request_win32(self, payload: dict[str, Any], *, timeout_ms: int = 3000) -> dict[str, Any]:
        kernel32, _ = _win32_apis()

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
