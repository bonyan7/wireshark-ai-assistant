from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from bridge.agent import Agent, load_state
from bridge.config import AppConfig
from bridge.llm import LLMError
from tests.helpers import tool_call


def make_config(directory: Path, **overrides) -> AppConfig:
    values = {
        "config_path": directory / "config.json",
        "config_dir": directory,
        "base_url": "http://127.0.0.1:9/v1",
        "model": "test",
        "max_rounds": 6,
        "max_calls_per_round": 8,
        "max_history_messages": 20,
        "max_output_chars": 12000,
    }
    values.update(overrides)
    return AppConfig(**values)


class FakeLLM:
    def __init__(self, results):
        self.results = list(results)
        self.calls = []

    def chat(self, messages, tools=None, tool_choice=None, temperature=None):
        self.calls.append({"messages": json.loads(json.dumps(messages)), "tools": tools})
        if not self.results:
            raise AssertionError("Unexpected model call")
        return self.results.pop(0)


def assistant(content: str = "", calls=None):
    return {
        "role": "assistant",
        "content": content,
        "tool_calls": calls or [],
        "finish_reason": "tool_calls" if calls else "stop",
    }


class AgentTests(unittest.TestCase):
    def test_final_answer_and_history(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            config = make_config(root)
            job_dir = root / "jobs" / "job1"
            job_dir.mkdir(parents=True)
            llm = FakeLLM([assistant("There are 2 DNS packets.")])
            agent = Agent(config, job_dir, "job1", None, {"tshark_available": False}, llm)
            result = agent.start({"request": "كم عدد حزم DNS؟"}, reset_history=False)
            self.assertEqual(result["status"], "final")
            self.assertIn("2 DNS", result["message"])
            history = json.loads((root / "session.json").read_text(encoding="utf-8"))
            self.assertEqual(history["messages"][0]["role"], "user")
            self.assertEqual(history["messages"][1]["content"], "There are 2 DNS packets.")

    def test_gui_action_suspends_and_resumes(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            config = make_config(root)
            job_dir = root / "jobs" / "job2"
            job_dir.mkdir(parents=True)
            llm = FakeLLM(
                [
                    assistant(
                        calls=[tool_call("call_1", "apply_display_filter", {"filter": "tcp"})],
                    ),
                    assistant("Applied the TCP filter."),
                ]
            )
            agent = Agent(config, job_dir, "job2", None, {}, llm)
            result = agent.start({"request": "show tcp"}, reset_history=True)
            self.assertEqual(result["status"], "actions")
            self.assertEqual(result["actions"][0]["action"], "apply_filter")
            state = load_state(job_dir, "job2")
            self.assertEqual(state["status"], "waiting_gui")
            self.assertEqual(len(state["pending"]), 1)

            resumed = agent.resume(
                state,
                {
                    "actions": [{"call_id": "call_1", "ok": True, "detail": "Applied"}],
                    "context": {"display_filter": "tcp"},
                },
            )
            self.assertEqual(resumed["status"], "final")
            self.assertIn("TCP", resumed["message"])
            tool_messages = [m for m in llm.calls[1]["messages"] if m["role"] == "tool"]
            self.assertEqual(tool_messages[0]["tool_call_id"], "call_1")
            self.assertIn("display_filter", tool_messages[0]["content"])

    def test_local_tool_results_are_returned_to_model(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            config = make_config(root)
            job_dir = root / "jobs" / "job3"
            job_dir.mkdir(parents=True)

            class Runner:
                capture = Path("x.pcap")

                def validate_filter(self, value):
                    return True, ""

                def capture_info(self):
                    return {"ok": True, "data": "1 packet"}

            llm = FakeLLM(
                [
                    assistant(calls=[tool_call("call_1", "get_capture_info", {})]),
                    assistant("One packet."),
                ]
            )
            agent = Agent(config, job_dir, "job3", Runner(), {"tshark_available": True}, llm)
            result = agent.start({"request": "how many packets?"}, reset_history=True)
            self.assertEqual(result["status"], "final")
            tool_message = [m for m in llm.calls[1]["messages"] if m["role"] == "tool"][0]
            self.assertIn("1 packet", tool_message["content"])

    def test_invalid_tool_call_is_reported_and_recovered(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            config = make_config(root)
            job_dir = root / "jobs" / "job4"
            job_dir.mkdir(parents=True)
            llm = FakeLLM(
                [
                    assistant(calls=[tool_call("call_1", "apply_display_filter", {})]),
                    assistant("I need a valid filter."),
                ]
            )
            agent = Agent(config, job_dir, "job4", None, {}, llm)
            result = agent.start({"request": "show tcp"}, reset_history=True)
            self.assertEqual(result["status"], "final")
            tool_message = [m for m in llm.calls[1]["messages"] if m["role"] == "tool"][0]
            self.assertIn("Missing required argument", tool_message["content"])

    def test_step_limit_adds_note(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            config = make_config(root, max_rounds=2)
            job_dir = root / "jobs" / "job5"
            job_dir.mkdir(parents=True)
            llm = FakeLLM(
                [
                    assistant(calls=[tool_call("call_1", "unknown_tool", {})]),
                    assistant(calls=[tool_call("call_2", "unknown_tool", {})]),
                    assistant("Partial answer."),
                ]
            )
            agent = Agent(config, job_dir, "job5", None, {}, llm)
            result = agent.start({"request": "analyze"}, reset_history=True)
            self.assertEqual(result["status"], "final")
            self.assertIn("step limit", result["message"].lower())
            self.assertIsNone(llm.calls[-1]["tools"])

    def test_failed_final_fallback_does_not_claim_a_working_backup_key(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            config = make_config(root, max_rounds=1)
            job_dir = root / "jobs" / "job-key-fail"
            job_dir.mkdir(parents=True)

            class FailingFinalLLM(FakeLLM):
                key_count = 2
                active_index = 0
                switched = False

                def chat(self, messages, tools=None, tool_choice=None, temperature=None):
                    if self.calls:
                        self.active_index = 1
                        self.switched = True
                        raise LLMError("All 2 configured API keys failed.")
                    return super().chat(messages, tools, tool_choice, temperature)

            llm = FailingFinalLLM(
                [assistant(calls=[tool_call("call_1", "unknown_tool", {})])]
            )
            agent = Agent(config, job_dir, "job-key-fail", None, {}, llm)
            result = agent.start({"request": "hello"}, reset_history=True)
            self.assertEqual(result["status"], "final")
            self.assertIn("step limit", result["message"].lower())
            self.assertNotIn("backup API key", result["message"])

    def test_key_failover_is_noted_and_recorded_in_state(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            config = make_config(root)
            job_dir = root / "jobs" / "job-key"
            job_dir.mkdir(parents=True)

            class SwitchingLLM(FakeLLM):
                key_count = 3
                active_index = 1
                switched = True

            llm = SwitchingLLM([assistant("Answer after failover.")])
            agent = Agent(config, job_dir, "job-key", None, {}, llm)
            result = agent.start({"request": "hello"}, reset_history=True)
            self.assertEqual(result["status"], "final")
            self.assertIn("backup API key", result["message"])
            state = load_state(job_dir, "job-key")
            self.assertTrue(state["key_failover"])
            self.assertEqual(state["key_index"], 1)
            self.assertEqual(state["key_count"], 3)

    def test_history_is_included_in_follow_up(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            config = make_config(root)
            job_dir = root / "jobs" / "job6"
            job_dir.mkdir(parents=True)
            first = FakeLLM([assistant("First answer.")])
            Agent(config, job_dir, "job6", None, {}, first).start(
                {"request": "first question"}, reset_history=True
            )

            job2 = root / "jobs" / "job7"
            job2.mkdir(parents=True)
            second = FakeLLM([assistant("Second answer.")])
            Agent(config, job2, "job7", None, {}, second).start(
                {"request": "second question"}, reset_history=False
            )
            contents = [m.get("content") for m in second.calls[0]["messages"]]
            self.assertIn("First answer.", contents)
            self.assertIn("first question", contents)


if __name__ == "__main__":
    unittest.main()
