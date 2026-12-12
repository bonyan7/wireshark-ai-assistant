from __future__ import annotations

import os
import subprocess
import tempfile
import unittest
from pathlib import Path

from bridge.protocol import write_lua_response, write_lua_table
from tests.helpers import write_pcap

TSHARK = Path(r"C:\Program Files\Wireshark\tshark.exe")

CHECKER = r'''
local function read(path)
    local handle = assert(io.open(path, "rb"))
    local data = handle:read("*a")
    handle:close()
    return data
end

local function load_table(path)
    local source = read(path)
    local chunk, err = load(source, "@" .. path)
    assert(chunk, err)
    local value = chunk()
    assert(type(value) == "table")
    return value
end

local response = load_table(os.getenv("RESP_PATH"))
local install = load_table(os.getenv("INSTALL_PATH"))
local out = assert(io.open(os.getenv("OUT_PATH"), "wb"))
out:write(response.status, "|", tostring(response.n), "|", response.message, "\n")
out:write(install.bridge_dir, "|", tostring(install.timeout_seconds), "\n")
out:close()
'''


class LuaPayloadTests(unittest.TestCase):
    @unittest.skipUnless(TSHARK.is_file(), "TShark is not installed")
    def test_response_and_install_lua_are_valid(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            pcap = write_pcap(root / "sample.pcap")
            response = root / "response.lua"
            install = root / "install.lua"
            checker = root / "checker.lua"
            out = root / "out.txt"

            message = 'مرحبا "Wireshark"\nسطر ثانٍ \\ %s'
            write_lua_response(
                root,
                {"status": "final", "message": message, "n": 3, "ok": True},
            )
            write_lua_table(
                install,
                {
                    "schema": 1,
                    "bridge_dir": r"C:\Program Files\Wireshark AI",
                    "timeout_seconds": 420,
                },
            )
            checker.write_text(CHECKER, encoding="utf-8")

            env = dict(os.environ)
            env.update(
                {
                    "RESP_PATH": str(response),
                    "INSTALL_PATH": str(install),
                    "OUT_PATH": str(out),
                }
            )
            result = subprocess.run(
                [
                    str(TSHARK),
                    "-X",
                    f"lua_script:{checker}",
                    "-r",
                    str(pcap),
                    "-c",
                    "1",
                    "-T",
                    "fields",
                    "-e",
                    "frame.number",
                ],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                env=env,
                timeout=30,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            data = out.read_text(encoding="utf-8")
            self.assertIn("final|3|" + message, data)
            self.assertIn(r"C:\Program Files\Wireshark AI|420", data)


if __name__ == "__main__":
    unittest.main()
