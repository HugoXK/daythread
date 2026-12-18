"""OS keychain storage for the home root key: one fixed mechanism per platform.

Values are base64 of the 32-byte key; errors never include key bytes.  Only the
test ``runner``/``api`` seam is injectable; no setting/env names a command.
"""

from __future__ import annotations

import base64
import hashlib
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any, Optional

from .errors import KeychainError, KeyUnavailable

SERVICE = "daythread"
KEY_LENGTH = 32
COMMAND_TIMEOUT = 10


def home_key_id(home: Path) -> str:
    """First 16 lowercase hex of sha256 of the resolved home path."""
    resolved = str(Path(home).expanduser().resolve())
    return hashlib.sha256(resolved.encode("utf-8")).hexdigest()[:16]


def _decode_value(raw: Any, mechanism: str) -> bytes:
    try:
        text = raw.decode("ascii") if isinstance(raw, (bytes, bytearray)) else str(raw)
        key = base64.b64decode(text.strip(), validate=True)
    except Exception:  # noqa: BLE001 - malformed helper output
        raise KeychainError("{} returned a malformed root key value".format(mechanism))
    if len(key) != KEY_LENGTH:
        raise KeychainError("{} returned a root key value of the wrong length".format(mechanism))
    return key


def _run(runner: Any, argv: list, mechanism: str, input_text: Optional[str] = None) -> Any:
    try:
        return runner(
            argv,
            input=input_text,
            capture_output=True,
            text=True,
            timeout=COMMAND_TIMEOUT,
        )
    except Exception:  # noqa: BLE001 - missing helper or timeout
        raise KeyUnavailable("{} helper failed to run".format(mechanism))


class KeychainBackend:
    """Root-key store contract shared by the three platform backends."""

    mechanism = "none"


class MacOSSecurityBackend(KeychainBackend):
    mechanism = "macos-security"

    def __init__(self, home: Path, runner: Any = None) -> None:
        self.account = "master:{}".format(home_key_id(home))
        self._runner = runner or subprocess.run

    def available(self) -> bool:
        return os.path.isfile("/usr/bin/security") and os.access("/usr/bin/security", os.X_OK)

    def _run(self, argv: list, input_text: Optional[str] = None) -> Any:
        return _run(self._runner, argv, self.mechanism, input_text)

    def get(self) -> Optional[bytes]:
        result = self._run(
            ["/usr/bin/security", "find-generic-password", "-a", self.account, "-s", SERVICE, "-w"]
        )
        if result.returncode == 44:
            return None
        if result.returncode != 0:
            raise KeyUnavailable("{} failed to read the root key entry".format(self.mechanism))
        return _decode_value(result.stdout, self.mechanism)

    def set(self, key: bytes) -> None:
        value = base64.b64encode(key).decode("ascii")
        result = self._run(
            ["/usr/bin/security", "add-generic-password", "-U", "-a", self.account, "-s", SERVICE, "-w", value]
        )
        if result.returncode != 0:
            raise KeyUnavailable("{} failed to write the root key entry".format(self.mechanism))

    def delete(self) -> None:
        result = self._run(
            ["/usr/bin/security", "delete-generic-password", "-a", self.account, "-s", SERVICE]
        )
        if result.returncode not in (0, 44):
            raise KeyUnavailable("{} failed to delete the root key entry".format(self.mechanism))


class LinuxSecretToolBackend(KeychainBackend):
    mechanism = "linux-secret-tool"

    def __init__(self, home: Path, runner: Any = None) -> None:
        self.account = "master:{}".format(home_key_id(home))
        self._runner = runner or subprocess.run

    def available(self) -> bool:
        return shutil.which("secret-tool") is not None

    def _run(self, argv: list, input_text: Optional[str] = None) -> Any:
        return _run(self._runner, argv, self.mechanism, input_text)

    def get(self) -> Optional[bytes]:
        result = self._run(
            ["secret-tool", "lookup", "service", SERVICE, "account", self.account]
        )
        if result.returncode == 1:
            return None
        if result.returncode != 0:
            raise KeyUnavailable("{} failed to read the root key entry".format(self.mechanism))
        return _decode_value(result.stdout, self.mechanism)

    def set(self, key: bytes) -> None:
        value = base64.b64encode(key).decode("ascii")
        result = self._run(
            [
                "secret-tool", "store", "--label=daythread root key",
                "service", SERVICE, "account", self.account,
            ],
            value + "\n",
        )
        if result.returncode != 0:
            raise KeyUnavailable("{} failed to write the root key entry".format(self.mechanism))

    def delete(self) -> None:
        result = self._run(
            ["secret-tool", "clear", "service", SERVICE, "account", self.account]
        )
        if result.returncode not in (0, 1):
            raise KeyUnavailable("{} failed to delete the root key entry".format(self.mechanism))


class _CtypesCredentialApi:
    """Thin ctypes wrapper over advapi32 CredReadW/CredWriteW/CredDeleteW."""

    def __init__(self) -> None:
        import ctypes
        from ctypes import wintypes

        self._ctypes = ctypes
        self._wintypes = wintypes
        self._advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)

        class CREDENTIALW(ctypes.Structure):
            _fields_ = [
                ("Flags", wintypes.DWORD),
                ("Type", wintypes.DWORD),
                ("TargetName", wintypes.LPWSTR),
                ("Comment", wintypes.LPWSTR),
                ("LastWritten", wintypes.FILETIME),
                ("CredentialBlobSize", wintypes.DWORD),
                ("CredentialBlob", ctypes.POINTER(ctypes.c_ubyte)),
                ("Persist", wintypes.DWORD),
                ("AttributeCount", wintypes.DWORD),
                ("Attributes", ctypes.c_void_p),
                ("TargetAlias", wintypes.LPWSTR),
                ("UserName", wintypes.LPWSTR),
            ]

        self._credential = CREDENTIALW

    def read(self, target: str) -> Optional[bytes]:
        ctypes = self._ctypes
        pointer = ctypes.POINTER(self._credential)()
        if not self._advapi32.CredReadW(target, 1, 0, ctypes.byref(pointer)):
            if ctypes.get_last_error() == 1168:  # ERROR_NOT_FOUND
                return None
            raise KeyUnavailable("windows-credential-manager could not read the generic credential")
        try:
            credential = pointer.contents
            return bytes(credential.CredentialBlob[: credential.CredentialBlobSize])
        finally:
            self._advapi32.CredFree(pointer)

    def write(self, target: str, blob: bytes) -> None:
        ctypes = self._ctypes
        buffer = (ctypes.c_ubyte * len(blob)).from_buffer_copy(blob)
        credential = self._credential(
            Flags=0,
            Type=1,  # CRED_TYPE_GENERIC
            TargetName=target,
            Comment=None,
            LastWritten=self._wintypes.FILETIME(),
            CredentialBlobSize=len(blob),
            CredentialBlob=buffer,
            Persist=2,  # CRED_PERSIST_LOCAL_MACHINE
            AttributeCount=0,
            Attributes=None,
            TargetAlias=None,
            UserName=None,
        )
        if not self._advapi32.CredWriteW(ctypes.byref(credential), 0):
            raise KeyUnavailable("windows-credential-manager could not write the generic credential")

    def delete(self, target: str) -> None:
        if not self._advapi32.CredDeleteW(target, 1, 0):
            if self._ctypes.get_last_error() == 1168:
                return
            raise KeyUnavailable("windows-credential-manager could not delete the generic credential")


class WindowsCredentialManagerBackend(KeychainBackend):
    mechanism = "windows-credential-manager"

    def __init__(self, home: Path, api: Any = None) -> None:
        self.target = "Daythread:master:{}".format(home_key_id(home))
        self._api = api

    def available(self) -> bool:
        return self._api is not None or sys.platform == "win32"

    def _credentials(self) -> Any:
        if self._api is None:
            if sys.platform != "win32":
                raise KeyUnavailable("{} for root keys is unavailable".format(self.mechanism))
            self._api = _CtypesCredentialApi()
        return self._api

    def get(self) -> Optional[bytes]:
        raw = self._credentials().read(self.target)
        if raw is None:
            return None
        return _decode_value(raw, self.mechanism)

    def set(self, key: bytes) -> None:
        self._credentials().write(self.target, base64.b64encode(key))

    def delete(self) -> None:
        self._credentials().delete(self.target)


def default_backend(home: Path) -> Optional[KeychainBackend]:
    """Select the one fixed mechanism for this platform; never configurable."""
    if sys.platform == "darwin":
        return MacOSSecurityBackend(home)
    if sys.platform.startswith("linux"):
        return LinuxSecretToolBackend(home)
    if sys.platform == "win32":
        return WindowsCredentialManagerBackend(home)
    return None
