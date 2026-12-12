"""Windows DPAPI helpers.

The setup script uses PowerShell's ConvertFrom-SecureString, which returns a
hex-encoded DPAPI blob scoped to the current Windows user.  This module only
decrypts that blob; the secret is never written to config.json or logs.
"""

from __future__ import annotations

import ctypes
import sys
from ctypes import wintypes


class DpapiError(RuntimeError):
    pass


class _DATA_BLOB(ctypes.Structure):
    _fields_ = [
        ("cbData", wintypes.DWORD),
        ("pbData", ctypes.POINTER(ctypes.c_byte)),
    ]


def _blob(data: bytes) -> tuple[_DATA_BLOB, ctypes.Array[ctypes.c_char]]:
    # Keep the buffer alive alongside the blob; a _DATA_BLOB stores only a raw
    # pointer and does not own the memory it points to.
    buffer = ctypes.create_string_buffer(data)
    return (
        _DATA_BLOB(len(data), ctypes.cast(buffer, ctypes.POINTER(ctypes.c_byte))),
        buffer,
    )


def decrypt_dpapi_hex(hex_text: str) -> str:
    if sys.platform != "win32":
        raise DpapiError("DPAPI is only available on Windows.")

    try:
        encrypted = bytes.fromhex(hex_text.strip())
    except ValueError as exc:
        raise DpapiError("Stored API key is not valid DPAPI hex data.") from exc
    if not encrypted:
        raise DpapiError("Stored API key is empty.")

    crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

    crypt_unprotect = crypt32.CryptUnprotectData
    crypt_unprotect.argtypes = [
        ctypes.POINTER(_DATA_BLOB),
        ctypes.POINTER(wintypes.LPWSTR),
        ctypes.POINTER(_DATA_BLOB),
        wintypes.LPVOID,
        wintypes.LPVOID,
        wintypes.DWORD,
        ctypes.POINTER(_DATA_BLOB),
    ]
    crypt_unprotect.restype = wintypes.BOOL

    local_free = kernel32.LocalFree
    local_free.argtypes = [wintypes.HLOCAL]
    local_free.restype = wintypes.HLOCAL

    input_blob, input_buffer = _blob(encrypted)  # noqa: F841 - buffer must stay alive
    output_blob = _DATA_BLOB()
    if not crypt_unprotect(
        ctypes.byref(input_blob),
        None,
        None,
        None,
        None,
        0,
        ctypes.byref(output_blob),
    ):
        error = ctypes.get_last_error()
        raise DpapiError(f"Windows DPAPI decryption failed (error {error}).")

    try:
        raw = ctypes.string_at(output_blob.pbData, output_blob.cbData)
    finally:
        if output_blob.pbData:
            local_free(ctypes.cast(output_blob.pbData, wintypes.HLOCAL))

    # ConvertFrom-SecureString stores the plaintext as UTF-16LE.
    try:
        if len(raw) >= 2 and raw[:2] == b"\xff\xfe":
            value = raw[2:].decode("utf-16-le")
        else:
            value = raw.decode("utf-16-le")
    except UnicodeDecodeError as exc:
        raise DpapiError("Decrypted API key is not valid UTF-16 text.") from exc
    return value.rstrip("\x00")
