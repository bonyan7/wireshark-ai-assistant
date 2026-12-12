from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from bridge.config import (
    AppConfig,
    ConfigError,
    is_local_base_url,
    load_api_keys,
    load_config,
    parse_api_keys,
)


def without_key_env() -> dict[str, str]:
    return {
        key: value
        for key, value in os.environ.items()
        if key not in {"WIRESHARK_AI_API_KEYS", "WIRESHARK_AI_API_KEY"}
    }


class ConfigTests(unittest.TestCase):
    def test_local_base_url_requires_a_real_loopback_host(self) -> None:
        self.assertTrue(is_local_base_url("http://127.0.0.1:11434/v1"))
        self.assertTrue(is_local_base_url("http://localhost:11434/v1"))
        self.assertTrue(is_local_base_url("http://[::1]:11434/v1"))
        self.assertTrue(is_local_base_url("http://localhost"))
        self.assertFalse(is_local_base_url("http://localhost.evil.com/v1"))
        self.assertFalse(is_local_base_url("http://127.0.0.1.evil.com/v1"))
        self.assertFalse(is_local_base_url("https://api.openai.com/v1"))

    def test_load_config_rejects_plain_http_to_a_non_local_host(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "config.json"
            path.write_text(
                json.dumps(
                    {
                        "base_url": "http://127.0.0.1.evil.com/v1",
                        "model": "test-model",
                    }
                ),
                encoding="utf-8",
            )
            with self.assertRaises(ConfigError):
                load_config(path)

    def test_load_config_accepts_https_and_localhost(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "config.json"
            for base_url in ("https://api.openai.com/v1", "http://localhost:11434/v1"):
                path.write_text(
                    json.dumps({"base_url": base_url, "model": "test-model"}),
                    encoding="utf-8",
                )
                config = load_config(path)
                self.assertEqual(config.base_url, base_url.rstrip("/"))


class ApiKeyTests(unittest.TestCase):
    def test_parse_api_keys_splits_and_deduplicates(self) -> None:
        text = " key1\nkey2,key3;key1\r\n  key4  "
        self.assertEqual(
            parse_api_keys(text), ["key1", "key2", "key3", "key4"]
        )
        self.assertEqual(parse_api_keys(""), [])
        self.assertEqual(parse_api_keys(" , ; \n "), [])

    def test_appconfig_exposes_first_key_for_legacy_callers(self) -> None:
        config = AppConfig(
            config_path=Path("config.json"),
            config_dir=Path("."),
            api_keys=["first", "second"],
        )
        self.assertEqual(config.api_key, "first")
        self.assertEqual(config.sanitized_summary()["api_key_count"], 2)
        self.assertTrue(config.sanitized_summary()["has_api_key"])

    def test_multi_key_environment_wins_over_legacy_single_key(self) -> None:
        env = without_key_env()
        env["WIRESHARK_AI_API_KEYS"] = "k1,k2\nk3"
        env["WIRESHARK_AI_API_KEY"] = "legacy"
        with tempfile.TemporaryDirectory() as temp, mock.patch.dict(
            os.environ, env, clear=True
        ):
            self.assertEqual(load_api_keys(Path(temp)), ["k1", "k2", "k3"])

    def test_legacy_single_key_environment_is_accepted(self) -> None:
        env = without_key_env()
        env["WIRESHARK_AI_API_KEY"] = "legacy-key"
        with tempfile.TemporaryDirectory() as temp, mock.patch.dict(
            os.environ, env, clear=True
        ):
            self.assertEqual(load_api_keys(Path(temp)), ["legacy-key"])

    def test_reads_newline_separated_keys_from_dpapi_file(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "api_key.dpapi").write_text("ABCD", encoding="ascii")
            with mock.patch.dict(os.environ, without_key_env(), clear=True), mock.patch(
                "bridge.dpapi.decrypt_dpapi_hex",
                return_value="key-one\nkey-two\nkey-one",
            ):
                self.assertEqual(load_api_keys(root), ["key-one", "key-two"])

    def test_required_without_any_key_raises(self) -> None:
        with tempfile.TemporaryDirectory() as temp, mock.patch.dict(
            os.environ, without_key_env(), clear=True
        ):
            with self.assertRaises(ConfigError):
                load_api_keys(Path(temp), required=True)


if __name__ == "__main__":
    unittest.main()
