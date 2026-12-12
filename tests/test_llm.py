from __future__ import annotations

import unittest
from pathlib import Path
from unittest import mock

from bridge.config import AppConfig
from bridge.llm import LLMClient, LLMError
from tests.helpers import FakeProvider


def make_client(
    base_url: str,
    key: str = "sk-test-secret",
    *,
    keys: list[str] | None = None,
    start_index: int = 0,
    on_key_change=None,
) -> LLMClient:
    config = AppConfig(config_path=Path("config.json"), config_dir=Path("."), base_url=base_url, model="test-model")
    return LLMClient(
        config,
        keys if keys is not None else key,
        start_index=start_index,
        on_key_change=on_key_change,
    )


class LLMTests(unittest.TestCase):
    def test_chat_returns_message_and_tool_calls(self) -> None:
        with FakeProvider() as provider:
            provider.queue(
                {
                    "choices": [
                        {
                            "message": {
                                "role": "assistant",
                                "content": "hello",
                                "tool_calls": [
                                    {
                                        "id": "call_1",
                                        "type": "function",
                                        "function": {"name": "list_packets", "arguments": '{"limit": 5}'},
                                    }
                                ],
                            },
                            "finish_reason": "tool_calls",
                        }
                    ]
                }
            )
            result = make_client(provider.base_url).chat([{"role": "user", "content": "hi"}])
            self.assertEqual(result["content"], "hello")
            self.assertEqual(result["tool_calls"][0]["function"]["name"], "list_packets")
            self.assertEqual(provider.requests[0]["model"], "test-model")
            self.assertEqual(provider.headers[0]["Authorization"], "Bearer sk-test-secret")

    def test_retries_retryable_status(self) -> None:
        with FakeProvider() as provider:
            provider.queue({"error": {"message": "temporary"}}, status=503)
            provider.queue_message(content="ok")
            with mock.patch("bridge.llm.time.sleep", return_value=None):
                result = make_client(provider.base_url).chat([{"role": "user", "content": "hi"}])
            self.assertEqual(result["content"], "ok")
            self.assertEqual(len(provider.requests), 2)

    def test_does_not_retry_auth_error_and_redacts_key(self) -> None:
        with FakeProvider() as provider:
            provider.queue({"error": {"message": "bad key sk-test-secret"}}, status=401)
            client = make_client(provider.base_url)
            with self.assertRaises(LLMError) as ctx:
                client.chat([{"role": "user", "content": "hi"}])
            self.assertNotIn("sk-test-secret", str(ctx.exception))
            self.assertIn("401", str(ctx.exception))
            self.assertEqual(len(provider.requests), 1)

    def test_non_json_response_is_reported(self) -> None:
        with FakeProvider() as provider:
            provider.queue("<html>not json</html>")
            with self.assertRaises(LLMError):
                make_client(provider.base_url).chat([{"role": "user", "content": "hi"}])

    def test_endpoint_normalization(self) -> None:
        config = AppConfig(
            config_path=Path("c.json"),
            config_dir=Path("."),
            base_url="http://localhost:1234/v1/",
            model="m",
        )
        self.assertEqual(LLMClient(config, "").url, "http://localhost:1234/v1/chat/completions")
        config.base_url = "http://localhost:1234/v1/chat/completions"
        self.assertEqual(LLMClient(config, "").url, "http://localhost:1234/v1/chat/completions")

    def test_rotates_to_next_key_on_quota_error(self) -> None:
        with FakeProvider() as provider:
            provider.queue({"error": {"message": "quota exhausted for sk-one"}}, status=429)
            provider.queue_message(content="ok")
            changes: list[int] = []
            client = make_client(
                provider.base_url,
                keys=["sk-one", "sk-two"],
                on_key_change=changes.append,
            )
            result = client.chat([{"role": "user", "content": "hi"}])
            self.assertEqual(result["content"], "ok")
            self.assertEqual(client.active_index, 1)
            self.assertTrue(client.switched)
            self.assertEqual(changes, [1])
            self.assertEqual(provider.headers[0]["Authorization"], "Bearer sk-one")
            self.assertEqual(provider.headers[1]["Authorization"], "Bearer sk-two")

    def test_rotates_on_quota_related_400(self) -> None:
        with FakeProvider() as provider:
            provider.queue({"error": {"message": "insufficient credit"}}, status=400)
            provider.queue_message(content="ok")
            client = make_client(provider.base_url, keys=["k1", "k2"])
            result = client.chat([{"role": "user", "content": "hi"}])
            self.assertEqual(result["content"], "ok")
            self.assertEqual(client.active_index, 1)
            self.assertEqual(len(provider.requests), 2)

    def test_rotates_on_gemini_style_400_invalid_key(self) -> None:
        with FakeProvider() as provider:
            provider.queue(
                {"error": {"message": "API key not valid. Please pass a valid API key."}},
                status=400,
            )
            provider.queue_message(content="ok")
            client = make_client(provider.base_url, keys=["bad-key", "good-key"])
            result = client.chat([{"role": "user", "content": "hi"}])
            self.assertEqual(result["content"], "ok")
            self.assertEqual(client.active_index, 1)
            self.assertEqual(
                provider.headers[1]["Authorization"], "Bearer good-key"
            )

    def test_rotates_on_gemini_generic_400_valid_api_key(self) -> None:
        with FakeProvider() as provider:
            provider.queue(
                [
                    {
                        "error": {
                            "code": 400,
                            "message": "Please pass a valid API key",
                            "status": "INVALID_ARGUMENT",
                        }
                    }
                ],
                status=400,
            )
            provider.queue_message(content="ok")
            client = make_client(provider.base_url, keys=["bad-key", "good-key"])
            result = client.chat([{"role": "user", "content": "hi"}])
            self.assertEqual(result["content"], "ok")
            self.assertEqual(client.active_index, 1)
            self.assertEqual(len(provider.requests), 2)
            self.assertEqual(
                provider.headers[1]["Authorization"], "Bearer good-key"
            )

    def test_rotates_on_quota_error_reported_inside_200(self) -> None:
        with FakeProvider() as provider:
            provider.queue({"error": {"message": "quota exceeded"}}, status=200)
            provider.queue_message(content="ok")
            client = make_client(provider.base_url, keys=["k1", "k2"])
            result = client.chat([{"role": "user", "content": "hi"}])
            self.assertEqual(result["content"], "ok")
            self.assertEqual(client.active_index, 1)
            self.assertEqual(len(provider.requests), 2)

    def test_non_quota_400_does_not_rotate(self) -> None:
        with FakeProvider() as provider:
            provider.queue({"error": {"message": "unknown model"}}, status=400)
            client = make_client(provider.base_url, keys=["k1", "k2"])
            with self.assertRaises(LLMError):
                client.chat([{"role": "user", "content": "hi"}])
            self.assertEqual(len(provider.requests), 1)
            self.assertFalse(client.switched)

    def test_all_keys_rejected_redacts_every_key(self) -> None:
        with FakeProvider() as provider:
            provider.queue({"error": {"message": "bad key sk-one"}}, status=401)
            provider.queue({"error": {"message": "bad key sk-two"}}, status=401)
            client = make_client(provider.base_url, keys=["sk-one", "sk-two"])
            with self.assertRaises(LLMError) as ctx:
                client.chat([{"role": "user", "content": "hi"}])
            message = str(ctx.exception)
            self.assertNotIn("sk-one", message)
            self.assertNotIn("sk-two", message)
            self.assertIn("2 configured API keys", message)
            self.assertIn("401", message)
            self.assertEqual(len(provider.requests), 2)

    def test_does_not_retry_a_key_that_failed_earlier_in_the_job(self) -> None:
        with FakeProvider() as provider:
            provider.queue({"error": {"message": "quota exhausted"}}, status=429)
            provider.queue_message(content="ok")
            client = make_client(provider.base_url, keys=["k1", "k2"])
            client.chat([{"role": "user", "content": "first"}])
            self.assertEqual(client.active_index, 1)

            provider.queue({"error": {"message": "bad key"}}, status=401)
            with self.assertRaises(LLMError):
                client.chat([{"role": "user", "content": "second"}])
            self.assertEqual(len(provider.requests), 3)
            self.assertEqual(
                [h["Authorization"] for h in provider.headers],
                ["Bearer k1", "Bearer k2", "Bearer k2"],
            )

    def test_start_index_selects_the_remembered_key(self) -> None:
        with FakeProvider() as provider:
            provider.queue_message(content="ok")
            client = make_client(
                provider.base_url,
                keys=["first-key", "remembered-key"],
                start_index=1,
            )
            client.chat([{"role": "user", "content": "hi"}])
            self.assertEqual(
                provider.headers[0]["Authorization"], "Bearer remembered-key"
            )
            self.assertFalse(client.switched)

    def test_retryable_5xx_stays_on_the_same_key(self) -> None:
        with FakeProvider() as provider:
            provider.queue({"error": {"message": "temporary"}}, status=503)
            provider.queue_message(content="ok")
            client = make_client(provider.base_url, keys=["k1", "k2"])
            with mock.patch("bridge.llm.time.sleep", return_value=None):
                result = client.chat([{"role": "user", "content": "hi"}])
            self.assertEqual(result["content"], "ok")
            self.assertEqual(len(provider.requests), 2)
            self.assertTrue(
                all(h["Authorization"] == "Bearer k1" for h in provider.headers)
            )
            self.assertFalse(client.switched)


if __name__ == "__main__":
    unittest.main()
