"""The macOS side of `agent_session.py`: `sysctl`, `proc_pidinfo` and the Security framework.

Only public interfaces, called through ctypes. The struct offsets come from the 64-bit SDK
headers `sys/sysctl.h` and `sys/proc_info.h`, and the tests check them on the running system.
"""

from __future__ import annotations

import ctypes
import errno
import os
import struct
from collections.abc import Generator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from .agent_session import AUDIT_TOKEN, LOCAL_PEERTOKEN, Peer, Process, Signature
from .server import SOL_LOCAL, SupportsGetsockopt

#: The designated requirement of the native Claude Code binary: its identifier, signed with a
#: Developer ID certificate of Anthropic's team.
CLAUDE_CODE = (
    'identifier "com.anthropic.claude-code" and anchor apple generic'
    " and certificate 1[field.1.2.840.113635.100.6.2.6] exists"
    " and certificate leaf[field.1.2.840.113635.100.6.1.13] exists"
    ' and certificate leaf[subject.OU] = "Q6L2SF6YDW"'
)

_FRAMEWORKS = "/System/Library/Frameworks"

# sysctl kern.proc.pid.<pid> -> struct kinfo_proc
_KERN_PROC_PID = (1, 14, 1)
_KINFO_SIZE = 648
_START = struct.Struct("=qi")  # p_starttime, at offset 0
_STAT, _PID, _UID, _PPID = 36, 40, 420, 560
_SZOMB = 5

# proc_pidinfo(PROC_PIDVNODEPATHINFO) -> struct proc_vnodepathinfo
_VNODEPATHINFO = 9
_VNODEPATH_SIZE = 2352
_CDIR_PATH, _MAXPATHLEN = 152, 1024

_CF_NUMBER_INT = 9
_CF_UTF8 = 0x08000100

_SEC_OK = 0
_SEC_REQUIREMENT_FAILED = -67050
_SEC_UNSIGNED = -67062
_SEC_NO_SUCH_CODE = -67065


class MacSystem:
    """The running Mac, as `agent_session.System`."""

    def __init__(self) -> None:
        pointer, size, flags = ctypes.c_void_p, ctypes.c_long, ctypes.c_uint32
        self._libc: Any = ctypes.CDLL(None, use_errno=True)
        self._libc.sysctl.argtypes = [
            pointer,
            ctypes.c_uint,
            pointer,
            pointer,
            pointer,
            ctypes.c_size_t,
        ]
        self._libc.proc_pidinfo.argtypes = [
            ctypes.c_int,
            ctypes.c_int,
            ctypes.c_uint64,
            pointer,
            ctypes.c_int,
        ]
        cf: Any = ctypes.CDLL(f"{_FRAMEWORKS}/CoreFoundation.framework/CoreFoundation")
        for name, argtypes in {
            "CFNumberCreate": [pointer, size, pointer],
            "CFDataCreate": [pointer, ctypes.c_char_p, size],
            "CFStringCreateWithCString": [pointer, ctypes.c_char_p, flags],
            "CFDictionaryCreate": [pointer, pointer, pointer, size, pointer, pointer],
        }.items():
            function = getattr(cf, name)
            function.argtypes, function.restype = argtypes, pointer
        cf.CFRelease.argtypes, cf.CFRelease.restype = [pointer], None
        sec: Any = ctypes.CDLL(f"{_FRAMEWORKS}/Security.framework/Security")
        sec.SecCodeCopyGuestWithAttributes.argtypes = [pointer, pointer, flags, pointer]
        sec.SecRequirementCreateWithString.argtypes = [pointer, flags, pointer]
        sec.SecCodeCheckValidity.argtypes = [pointer, flags, pointer]
        self._cf, self._sec = cf, sec
        self._by_pid = pointer.in_dll(sec, "kSecGuestAttributePid")
        self._by_token = pointer.in_dll(sec, "kSecGuestAttributeAudit")
        self._key_callbacks = ctypes.addressof(
            ctypes.c_char.in_dll(cf, "kCFTypeDictionaryKeyCallBacks")
        )
        self._value_callbacks = ctypes.addressof(
            ctypes.c_char.in_dll(cf, "kCFTypeDictionaryValueCallBacks")
        )
        self._claude_code = self.requirement(CLAUDE_CODE)

    def peer(self, sock: SupportsGetsockopt) -> Peer:
        token = sock.getsockopt(SOL_LOCAL, LOCAL_PEERTOKEN, AUDIT_TOKEN.size)
        if len(token) != AUDIT_TOKEN.size:
            raise OSError(errno.EPROTO, f"unexpected audit token size {len(token)}")
        return Peer(int(AUDIT_TOKEN.unpack(token)[5]), token)

    def is_current(self, peer: Peer) -> bool:
        data = self._created(self._cf.CFDataCreate(None, peer.token, len(peer.token)))
        with self._guest(self._by_token, data) as (status, _):
            return status == _SEC_OK

    def process(self, pid: int) -> Process | None:
        mib = (ctypes.c_int * 4)(*_KERN_PROC_PID, pid)
        buffer = ctypes.create_string_buffer(_KINFO_SIZE)
        size = ctypes.c_size_t(_KINFO_SIZE)
        if self._libc.sysctl(mib, 4, buffer, ctypes.byref(size), None, 0) != 0:
            code = ctypes.get_errno()
            raise OSError(code, os.strerror(code))
        if size.value == 0:
            return None
        raw = buffer.raw
        if size.value != _KINFO_SIZE or _int(raw, _PID) != pid:
            raise OSError(errno.EPROTO, f"unexpected kinfo_proc for pid {pid}")
        if raw[_STAT] == _SZOMB:
            return None
        seconds, micros = _START.unpack_from(raw, 0)
        uid = _int(raw, _UID) & 0xFFFFFFFF
        return Process(pid, _int(raw, _PPID), uid, seconds * 1_000_000 + micros)

    def signature(self, pid: int) -> Signature:
        return self.check(pid, self._claude_code)

    def check(self, pid: int, requirement: ctypes.c_void_p) -> Signature:
        """Whether the running process `pid` is validly signed and meets `requirement`."""
        value = ctypes.c_int(pid)
        number = self._created(self._cf.CFNumberCreate(None, _CF_NUMBER_INT, ctypes.byref(value)))
        with self._guest(self._by_pid, number) as (status, code):
            if status == _SEC_OK:
                status = int(self._sec.SecCodeCheckValidity(code, 0, requirement))
        if status == _SEC_OK:
            return Signature.CLAUDE_CODE
        if status in (_SEC_REQUIREMENT_FAILED, _SEC_UNSIGNED, _SEC_NO_SUCH_CODE):
            return Signature.OTHER
        return Signature.UNKNOWN

    def requirement(self, text: str) -> ctypes.c_void_p:
        """Compile a code requirement. It is kept for the life of the process."""
        string = self._created(
            self._cf.CFStringCreateWithCString(None, text.encode("utf-8"), _CF_UTF8)
        )
        requirement = ctypes.c_void_p()
        try:
            status = self._sec.SecRequirementCreateWithString(string, 0, ctypes.byref(requirement))
        finally:
            self._cf.CFRelease(string)
        # A null requirement would accept any valid signature.
        if status != _SEC_OK or not requirement.value:
            raise OSError(errno.EINVAL, f"cannot compile the code requirement ({status})")
        return requirement

    def cwd(self, pid: int) -> Path:
        buffer = ctypes.create_string_buffer(_VNODEPATH_SIZE)
        size = self._libc.proc_pidinfo(pid, _VNODEPATHINFO, 0, buffer, _VNODEPATH_SIZE)
        if size != _VNODEPATH_SIZE:
            raise OSError(ctypes.get_errno() or errno.EPROTO, f"no directory for pid {pid}")
        raw = buffer.raw[_CDIR_PATH : _CDIR_PATH + _MAXPATHLEN].split(b"\0", 1)[0]
        if not raw.startswith(b"/"):
            raise OSError(errno.ENOENT, f"no directory for pid {pid}")
        return Path(os.fsdecode(raw))

    def _created(self, ref: int | None) -> int:
        if not ref:
            raise OSError(errno.ENOMEM, "CoreFoundation returned no object")
        return ref

    @contextmanager
    def _guest(self, key: ctypes.c_void_p, value: int) -> Generator[tuple[int, ctypes.c_void_p]]:
        """The running code that `key: value` names, with the lookup's status. Releases `value`."""
        code = ctypes.c_void_p()
        try:
            attributes = self._created(
                self._cf.CFDictionaryCreate(
                    None,
                    (ctypes.c_void_p * 1)(key.value),
                    (ctypes.c_void_p * 1)(value),
                    1,
                    self._key_callbacks,
                    self._value_callbacks,
                )
            )
        finally:
            self._cf.CFRelease(value)
        try:
            status = self._sec.SecCodeCopyGuestWithAttributes(
                None, attributes, 0, ctypes.byref(code)
            )
            yield int(status), code
        finally:
            self._cf.CFRelease(attributes)
            if code.value:
                self._cf.CFRelease(code)


def _int(raw: bytes, offset: int) -> int:
    return int.from_bytes(raw[offset : offset + 4], "little", signed=True)
