"""End-to-end test of the Lua plugin against the real Python bridge.

The plugin is loaded by TShark with its GUI functions stubbed, then its Ask
menu callback is invoked.  That exercises the same file protocol, pythonw
launch, wait_for_file.vbs loop, action execution, and resume path used inside
Wireshark, without needing an interactive desktop session.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from bridge.protocol import write_lua_table
from tests.helpers import FakeProvider, make_config, tool_call, write_pcap

ROOT = Path(__file__).resolve().parents[1]
TSHARK = Path(r"C:\Program Files\Wireshark\tshark.exe")
PYTHONW = Path(sys.executable).with_name("pythonw.exe")
PLUGIN = ROOT / "wireshark_plugin" / "ai_assistant.lua"
WAIT_VBS = ROOT / "wireshark_plugin" / "wait_for_file.vbs"

HARNESS = r'''
local out_path = assert(os.getenv("OUT_PATH"))
local answer = nil
local applied_filter = ""
local failures = {}
local menus = {}

local env = setmetatable({}, { __index = _G })
env.gui_enabled = function() return true end
env.get_version = function() return "4.6.8" end
env.get_filter = function() return applied_filter end
env.set_filter = function(value) applied_filter = tostring(value or "") end
env.apply_filter = function() end
env.set_color_filter_slot = function() end
env.reload_packets = function() end
env.redissect_packets = function() end
env.copy_to_clipboard = function() end
env.browser_open_url = function() end
env.report_failure = function(message) failures[#failures + 1] = tostring(message) end
env.register_menu = function(name, callback) menus[name] = callback end
env.register_packet_menu = function() end

local TextStub = {}
TextStub.__index = TextStub
function TextStub:set(text) answer = tostring(text or "") end
function TextStub:set_editable() end
function TextStub:add_button() end
function TextStub:close() end
env.TextWindow = { new = function() return setmetatable({}, TextStub) end }

local ProgStub = {}
ProgStub.__index = ProgStub
function ProgStub:update() end
function ProgStub:stopped() return false end
function ProgStub:close() end
env.ProgDlg = { new = function() return setmetatable({}, ProgStub) end }

env.new_dialog = function(_title, action, params)
    local value = params and params.value
    if value == nil or value == "" then
        value = "اعرض UDP فقط"
    end
    action(value)
end

local handle = assert(io.open(os.getenv("PLUGIN_PATH"), "rb"))
local source = handle:read("*a")
handle:close()
local chunk, err = load(source, "@ai_assistant.lua", "t", env)
assert(chunk, err)
chunk()

local ask = menus["AI Assistant/Ask… (اسأل)"]
assert(ask, "Ask menu was not registered")
ask()

local out = assert(io.open(out_path, "wb"))
out:write("answer=", tostring(answer or ""), "\n")
out:write("filter=", applied_filter, "\n")
out:write("failures=", table.concat(failures, " | "), "\n")
out:close()
'''


@unittest.skipUnless(os.name == "nt", "The Lua plugin is Windows-only")
@unittest.skipUnless(TSHARK.is_file(), "TShark is not installed")
@unittest.skipUnless(PYTHONW.is_file(), "pythonw.exe is not available")
@unittest.skipUnless(WAIT_VBS.is_file(), "wait_for_file.vbs is missing")
class LuaFlowTests(unittest.TestCase):
    def test_ask_applies_action_and_returns_final_answer(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wsai-flow-") as temp:
            temp_root = Path(temp)
            appdata = temp_root / "AppData"
            data_dir = appdata / "Wireshark" / "ai_assistant"
            data_dir.mkdir(parents=True)
            pcap = write_pcap(temp_root / "sample.pcap")
            final_answer = "تم تطبيق فلتر UDP بنجاح."

            with FakeProvider() as provider:
                config = make_config(data_dir / "config.json", provider.base_url)
                provider.queue({"error": {"message": "quota exhausted"}}, status=429)
                provider.queue_message(
                    tool_calls=[
                        tool_call("call_1", "apply_display_filter", {"filter": "udp"})
                    ],
                    finish_reason="tool_calls",
                )
                provider.queue_message(content=final_answer)

                write_lua_table(
                    data_dir / "install.lua",
                    {
                        "schema": 1,
                        "version": "0.1.0",
                        "data_dir": str(data_dir),
                        "bridge_dir": str(ROOT),
                        "pythonw": str(PYTHONW),
                        "config_path": str(config),
                        "wait_vbs": str(WAIT_VBS),
                        "timeout_seconds": 30,
                    },
                )

                harness = temp_root / "harness.lua"
                harness.write_text(HARNESS, encoding="utf-8")
                out_path = temp_root / "out.txt"
                env = dict(os.environ)
                env.pop("WIRESHARK_AI_API_KEY", None)
                env.update(
                    {
                        "APPDATA": str(appdata),
                        "PLUGIN_PATH": str(PLUGIN),
                        "OUT_PATH": str(out_path),
                        "WIRESHARK_AI_API_KEYS": "sk-test,sk-backup",
                        "WIRESHARK_AI_CAPTURE": str(pcap),
                    }
                )
                result = subprocess.run(
                    [
                        str(TSHARK),
                        "-X",
                        f"lua_script:{harness}",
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
                    timeout=120,
                )

                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertTrue(out_path.is_file(), result.stderr)
                output = out_path.read_text(encoding="utf-8")
                lines = dict(
                    line.split("=", 1)
                    for line in output.splitlines()
                    if "=" in line
                )
                answer_text = output.split("answer=", 1)[1].split("\nfilter=", 1)[0]
                self.assertEqual(lines.get("filter"), "udp")
                self.assertIn(final_answer, answer_text)
                self.assertIn("مفتاح احتياطي", answer_text)
                self.assertEqual(lines.get("failures"), "")

                self.assertEqual(len(provider.requests), 3)
                self.assertEqual(
                    provider.headers[0]["Authorization"], "Bearer sk-test"
                )
                self.assertEqual(
                    provider.headers[1]["Authorization"], "Bearer sk-backup"
                )
                self.assertEqual(
                    provider.headers[2]["Authorization"], "Bearer sk-backup"
                )
                key_state = json.loads(
                    (data_dir / "key_state.json").read_text(encoding="utf-8")
                )
                self.assertEqual(key_state["active_index"], 1)
                resumed = provider.requests[2].get("messages", [])
                tool_messages = [
                    message for message in resumed if message.get("role") == "tool"
                ]
                self.assertEqual(len(tool_messages), 1)
                self.assertEqual(tool_messages[0].get("tool_call_id"), "call_1")
                self.assertIn('"ok": true', tool_messages[0].get("content", ""))


if __name__ == "__main__":
    unittest.main()
