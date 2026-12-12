from __future__ import annotations

import os
import subprocess
import unittest

from bridge.dpapi import decrypt_dpapi_hex


@unittest.skipUnless(os.name == "nt", "DPAPI is Windows-only")
class DpapiTests(unittest.TestCase):
    def test_decrypts_powershell_securestring_blob(self) -> None:
        secret = "sk-test-dpapi-roundtrip"
        command = (
            "$secure = ConvertTo-SecureString -String "
            f"'{secret}' -AsPlainText -Force; "
            "ConvertFrom-SecureString -SecureString $secure"
        )
        result = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", command],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=30,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        encrypted = result.stdout.strip()
        self.assertTrue(encrypted)
        self.assertEqual(decrypt_dpapi_hex(encrypted), secret)


if __name__ == "__main__":
    unittest.main()
