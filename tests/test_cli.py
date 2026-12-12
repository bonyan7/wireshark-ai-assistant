from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from bridge import cli
from bridge.keypool import save_active_index
from tests.helpers import FakeProvider, make_config, tool_call, write_pcap


def read_response(job_dir: Path) -> dict:
    return json.loads((job_dir / "response.json").read_text(encoding="utf-8"))


class CliTests(unittest.TestCase):
    def test_local_tool_then_final(self) -> None:
        with tempfile.TemporaryDirectory() as temp, FakeProvider() as provider:
            root = Path(temp)
            pcap = write_pcap(root / "sample.pcap")
            config = make_config(root / "config.json", provider.base_url)
            job_id = "job-local"
            request_path = root / f"inbox-{job_id}.json"
            request_path.write_text(
                json.dumps(
                    {
                        "protocol_version": 1,
                        "mode": "start",
                        "job_id": job_id,
                        "request": "كم عدد الحزم؟",
                        "context": {
                            "capture_path": str(pcap),
                            "wireshark_version": "4.6.8",
                            "display_filter": "",
                        },
                    },
                    ensure_ascii=False,
                ),
                encoding="utf-8",
            )
            provider.queue_message(
                tool_calls=[tool_call("call_1", "get_capture_info", {})],
                finish_reason="tool_calls",
            )
            provider.queue_message(content="يوجد حزمة واحدة في الملف.")

            with mock.patch.dict(os.environ, {"WIRESHARK_AI_API_KEY": "sk-test"}):
                code = cli.main(
                    [
                        "--config",
                        str(config),
                        "--job",
                        job_id,
                        "--request",
                        str(request_path),
                        "--mode",
                        "start",
                    ]
                )
            self.assertEqual(code, 0)
            response = read_response(root / "jobs" / job_id)
            self.assertEqual(response["status"], "final")
            self.assertIn("حزمة", response["message"])
            self.assertEqual(len(provider.requests), 2)
            tool_message = [m for m in provider.requests[1]["messages"] if m["role"] == "tool"][0]
            self.assertIn("Number of packets", tool_message["content"])
            self.assertFalse(request_path.exists())

    def test_gui_action_then_resume(self) -> None:
        with tempfile.TemporaryDirectory() as temp, FakeProvider() as provider:
            root = Path(temp)
            pcap = write_pcap(root / "sample.pcap")
            config = make_config(root / "config.json", provider.base_url)
            job_id = "job-gui"
            request_path = root / f"inbox-{job_id}.json"
            request_path.write_text(
                json.dumps(
                    {
                        "request": "اعرض UDP فقط",
                        "context": {"capture_path": str(pcap), "wireshark_version": "4.6.8"},
                    }
                ),
                encoding="utf-8",
            )
            provider.queue_message(
                tool_calls=[tool_call("call_1", "apply_display_filter", {"filter": "udp"})],
                finish_reason="tool_calls",
            )
            provider.queue_message(content="تم تطبيق فلتر UDP.")

            with mock.patch.dict(os.environ, {"WIRESHARK_AI_API_KEY": "sk-test"}):
                code = cli.main(
                    [
                        "--config",
                        str(config),
                        "--job",
                        job_id,
                        "--request",
                        str(request_path),
                        "--mode",
                        "start",
                    ]
                )
                self.assertEqual(code, 0)
                job_dir = root / "jobs" / job_id
                first = read_response(job_dir)
                self.assertEqual(first["status"], "actions")
                self.assertEqual(first["actions"][0]["action"], "apply_filter")
                self.assertEqual(first["actions"][0]["filter"], "udp")

                (job_dir / "observations.json").write_text(
                    json.dumps(
                        {
                            "actions": [
                                {"call_id": "call_1", "ok": True, "detail": "Applied udp"}
                            ],
                            "context": {"display_filter": "udp"},
                        }
                    ),
                    encoding="utf-8",
                )
                code = cli.main(
                    [
                        "--config",
                        str(config),
                        "--job",
                        job_id,
                        "--mode",
                        "resume",
                    ]
                )
            self.assertEqual(code, 0)
            second = read_response(root / "jobs" / job_id)
            self.assertEqual(second["status"], "final")
            self.assertIn("UDP", second["message"])
            self.assertIn("Applied udp", json.dumps(provider.requests[1], ensure_ascii=False))

    def test_missing_api_key_produces_error_response(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            config = make_config(root / "config.json", "https://api.example.invalid/v1")
            job_id = "job-nokey"
            request_path = root / f"inbox-{job_id}.json"
            request_path.write_text(json.dumps({"request": "hello"}), encoding="utf-8")
            env = {k: v for k, v in os.environ.items() if k != "WIRESHARK_AI_API_KEY"}
            with mock.patch.dict(os.environ, env, clear=True):
                code = cli.main(
                    [
                        "--config",
                        str(config),
                        "--job",
                        job_id,
                        "--request",
                        str(request_path),
                        "--mode",
                        "start",
                    ]
                )
            self.assertEqual(code, 0)
            response = read_response(root / "jobs" / job_id)
            self.assertEqual(response["status"], "error")
            self.assertEqual(response["code"], "config")

    def test_rotates_key_persists_index_and_adds_note(self) -> None:
        with tempfile.TemporaryDirectory() as temp, FakeProvider() as provider:
            root = Path(temp)
            pcap = write_pcap(root / "sample.pcap")
            config = make_config(root / "config.json", provider.base_url)

            first_id = "job-rotate-1"
            first_request = root / f"inbox-{first_id}.json"
            first_request.write_text(
                json.dumps(
                    {
                        "request": "hello",
                        "context": {"capture_path": str(pcap), "wireshark_version": "4.6.8"},
                    }
                ),
                encoding="utf-8",
            )
            provider.queue({"error": {"message": "quota exhausted"}}, status=429)
            provider.queue_message(content="First answer.")

            with mock.patch.dict(
                os.environ, {"WIRESHARK_AI_API_KEYS": "key-one,key-two"}
            ):
                code = cli.main(
                    [
                        "--config",
                        str(config),
                        "--job",
                        first_id,
                        "--request",
                        str(first_request),
                        "--mode",
                        "start",
                    ]
                )
                self.assertEqual(code, 0)
                first = read_response(root / "jobs" / first_id)
                self.assertEqual(first["status"], "final")
                self.assertIn("First answer.", first["message"])
                self.assertIn("backup API key", first["message"])
                state = json.loads(
                    (root / "key_state.json").read_text(encoding="utf-8")
                )
                self.assertEqual(state["active_index"], 1)

                second_id = "job-rotate-2"
                second_request = root / f"inbox-{second_id}.json"
                second_request.write_text(
                    json.dumps(
                        {
                            "request": "again",
                            "context": {"capture_path": str(pcap), "wireshark_version": "4.6.8"},
                        }
                    ),
                    encoding="utf-8",
                )
                provider.queue_message(content="Second answer.")
                code = cli.main(
                    [
                        "--config",
                        str(config),
                        "--job",
                        second_id,
                        "--request",
                        str(second_request),
                        "--mode",
                        "start",
                    ]
                )
            self.assertEqual(code, 0)
            second = read_response(root / "jobs" / second_id)
            self.assertEqual(second["status"], "final")
            self.assertNotIn("backup API key", second["message"])
            self.assertEqual(provider.headers[0]["Authorization"], "Bearer key-one")
            self.assertEqual(provider.headers[1]["Authorization"], "Bearer key-two")
            self.assertEqual(provider.headers[2]["Authorization"], "Bearer key-two")

    def test_selftest_reports_key_count_and_active_index(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            config = make_config(root / "config.json", "https://example.invalid/v1")
            save_active_index(root, 1, 2)
            with mock.patch.dict(
                os.environ, {"WIRESHARK_AI_API_KEYS": "key-one,key-two"}
            ):
                report = cli._selftest(config)
            self.assertEqual(report["checks"]["api_key"]["count"], 2)
            self.assertEqual(report["checks"]["api_key"]["active_index"], 1)
            self.assertIn("active key 2 of 2", report["checks"]["api_key"]["detail"])

    def test_selftest_uses_default_config_when_omitted(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            data_dir = root / "Wireshark" / "ai_assistant"
            data_dir.mkdir(parents=True)
            make_config(data_dir / "config.json", "https://example.invalid/v1")
            with mock.patch.dict(
                os.environ,
                {
                    "APPDATA": str(root),
                    "WIRESHARK_AI_API_KEYS": "key-one,key-two",
                },
            ):
                code = cli.main(["--selftest"])
            self.assertEqual(code, 0)

    def test_emit_install_and_clear_history(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            config = make_config(root / "config.json", "https://example.invalid/v1")
            code = cli.main(
                [
                    "--emit-install",
                    "--data-dir",
                    str(root),
                    "--bridge-dir",
                    str(root),
                    "--pythonw",
                    os.sys.executable,
                    "--config",
                    str(config),
                ]
            )
            self.assertEqual(code, 0)
            install = (root / "install.lua").read_text(encoding="utf-8")
            self.assertIn("return {", install)
            self.assertIn("schema", install)

            (root / "session.json").write_text('{"messages":[]}', encoding="utf-8")
            code = cli.main(["--config", str(config), "--clear-history"])
            self.assertEqual(code, 0)
            self.assertFalse((root / "session.json").exists())


if __name__ == "__main__":
    unittest.main()
