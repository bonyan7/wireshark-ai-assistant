from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from bridge.protocol import lua_value, safe_id, write_json_atomic, write_lua_table


class ProtocolTests(unittest.TestCase):
    def test_lua_value_escapes_strings(self) -> None:
        value = 'a"b\\c\n\t\x01العربية'
        result = lua_value(value)
        self.assertTrue(result.startswith('"'))
        self.assertIn('\\"', result)
        self.assertIn("\\\\", result)
        self.assertIn("\\n", result)
        self.assertIn("\\t", result)
        self.assertIn("\\001", result)
        # Non-ASCII is emitted as decimal byte escapes, which is valid Lua.
        self.assertNotIn("العربية", result)

    def test_lua_value_containers(self) -> None:
        payload = {"ok": True, "n": 3, "items": ["a", None, 1.5]}
        result = lua_value(payload)
        self.assertIn('["ok"] = true', result)
        self.assertIn('["n"] = 3', result)
        self.assertIn('"a", nil, 1.5', result)

    def test_safe_id(self) -> None:
        self.assertEqual(safe_id("20260101-120000-abcd"), "20260101-120000-abcd")
        for value in ("../x", "a b", "", "a" * 81, "س"):
            with self.assertRaises(ValueError):
                safe_id(value)

    def test_atomic_write(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "state.json"
            write_json_atomic(path, {"hello": "world"})
            self.assertEqual(json.loads(path.read_text(encoding="utf-8")), {"hello": "world"})
            self.assertFalse(list(Path(temp).glob("*.tmp")))

    def test_write_lua_table(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "install.lua"
            write_lua_table(path, {"data_dir": "C:\\Temp", "schema": 1})
            text = path.read_text(encoding="utf-8")
            self.assertTrue(text.startswith("return {"))
            self.assertIn('["data_dir"] = "C:\\\\Temp"', text)


if __name__ == "__main__":
    unittest.main()
