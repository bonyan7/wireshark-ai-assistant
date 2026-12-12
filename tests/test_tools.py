from __future__ import annotations

import unittest
from pathlib import Path

from bridge.errors import ToolError
from bridge.tools import (
    TOOL_SCHEMAS,
    execute_local_tool,
    normalize_gui_action,
    validate_action_filter,
)


class FakeRunner:
    capture = Path("test.pcap")

    def __init__(self) -> None:
        self.calls = []

    def validate_filter(self, value: str):
        self.calls.append(("validate", value))
        return (False, "bad filter") if "BAD" in value else (True, "")

    def capture_info(self):
        return {"ok": True, "data": "info"}

    def list_packets(self, display_filter, fields, limit):
        self.calls.append(("list", display_filter, fields, limit))
        return {"ok": True, "data": "rows"}

    def packet_details(self, frame_number, include_bytes=False):
        return {"ok": True, "data": "details"}


class ToolTests(unittest.TestCase):
    def test_schemas_are_unique_and_namespaced(self) -> None:
        names = [item["function"]["name"] for item in TOOL_SCHEMAS]
        self.assertEqual(len(names), len(set(names)))
        self.assertIn("apply_display_filter", names)
        self.assertIn("get_capture_info", names)

    def test_gui_actions(self) -> None:
        self.assertEqual(
            normalize_gui_action("apply_display_filter", {"filter": " tcp "}),
            {"action": "apply_filter", "filter": "tcp"},
        )
        self.assertEqual(
            normalize_gui_action("isolate_packet", {"frame_number": "12"}),
            {"action": "isolate_frame", "frame": 12},
        )
        self.assertEqual(
            normalize_gui_action("colorize_packets", {"filter": "dns", "color_slot": 3}),
            {"action": "colorize", "filter": "dns", "color_slot": 3},
        )
        with self.assertRaises(ToolError):
            normalize_gui_action("colorize_packets", {"filter": "dns", "color_slot": 11})
        with self.assertRaises(ToolError):
            normalize_gui_action("apply_display_filter", {"filter": "tcp\nudp"})
        with self.assertRaises(ToolError):
            normalize_gui_action("does_not_exist", {})

    def test_filter_validation_uses_runner(self) -> None:
        runner = FakeRunner()
        validate_action_filter({"action": "apply_filter", "filter": "tcp"}, runner)
        with self.assertRaises(ToolError):
            validate_action_filter({"action": "apply_filter", "filter": "BAD"}, runner)
        validate_action_filter({"action": "isolate_frame", "frame": 4}, runner)

    def test_local_tool_dispatch(self) -> None:
        runner = FakeRunner()
        self.assertEqual(execute_local_tool(runner, "get_capture_info", {})["data"], "info")
        result = execute_local_tool(
            runner,
            "list_packets",
            {"display_filter": "udp", "fields": ["frame.number"], "limit": 5},
        )
        self.assertEqual(result["data"], "rows")
        self.assertIn(("list", "udp", ["frame.number"], 5), runner.calls)

    def test_local_tool_rejects_bad_input(self) -> None:
        runner = FakeRunner()
        with self.assertRaises(ToolError):
            execute_local_tool(runner, "get_packet_details", {"frame_number": 0})
        with self.assertRaises(ToolError):
            execute_local_tool(runner, "get_conversations", {"protocol": "dns"})
        with self.assertRaises(ToolError):
            execute_local_tool(runner, "get_field_values", {"field": "ip.dst;rm"})


if __name__ == "__main__":
    unittest.main()
