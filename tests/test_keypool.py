from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from bridge.keypool import load_active_index, save_active_index


class KeyPoolTests(unittest.TestCase):
    def test_saves_and_loads_the_active_index(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            self.assertTrue(save_active_index(root, 1, 3))
            self.assertEqual(load_active_index(root, 3), 1)
            data = json.loads((root / "key_state.json").read_text(encoding="utf-8"))
            self.assertEqual(data["active_index"], 1)
            self.assertEqual(data["key_count"], 3)
            self.assertEqual(set(data), {"version", "active_index", "key_count"})

    def test_missing_or_invalid_state_starts_at_the_first_key(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            self.assertEqual(load_active_index(root, 3), 0)
            (root / "key_state.json").write_text("not json", encoding="utf-8")
            self.assertEqual(load_active_index(root, 3), 0)
            (root / "key_state.json").write_text(
                json.dumps({"active_index": 9}), encoding="utf-8"
            )
            self.assertEqual(load_active_index(root, 3), 0)

    def test_ignores_state_when_no_keys_are_configured(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            self.assertFalse(save_active_index(root, 0, 0))
            self.assertEqual(load_active_index(root, 0), 0)

    def test_clamps_saved_index(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            self.assertTrue(save_active_index(root, 99, 2))
            self.assertEqual(load_active_index(root, 2), 1)


if __name__ == "__main__":
    unittest.main()
