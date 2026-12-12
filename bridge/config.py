from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

DEFAULT_BASE_URL = "https://api.openai.com/v1"
DEFAULT_MODEL = "gpt-4.1-mini"
ENV_API_KEY = "WIRESHARK_AI_API_KEY"
ENV_API_KEYS = "WIRESHARK_AI_API_KEYS"
ENV_CAPTURE = "WIRESHARK_AI_CAPTURE"
KEY_STATE_FILE = "key_state.json"
API_KEY_SEPARATOR_RE = re.compile(r"[\r\n,;]+")
LOCAL_BASE_URL_RE = re.compile(
    r"^http://(127\.0\.0\.1|localhost|\[::1\])(?::\d+)?(/|$)", re.I
)


def is_local_base_url(value: str) -> bool:
    """True only for HTTP URLs whose host is literally localhost/loopback."""
    return bool(LOCAL_BASE_URL_RE.match((value or "").strip()))


class ConfigError(RuntimeError):
    """Raised when the local configuration cannot be used safely."""


def _as_int(value: Any, default: int, minimum: int, maximum: int) -> int:
    try:
        number = int(value)
    except (TypeError, ValueError):
        return default
    return max(minimum, min(maximum, number))


def _as_float(value: Any, default: float, minimum: float, maximum: float) -> float:
    try:
        number = float(value)
    except (TypeError, ValueError):
        return default
    return max(minimum, min(maximum, number))


def _as_bool(value: Any, default: bool) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        return value.strip().lower() in {"1", "true", "yes", "on"}
    if isinstance(value, (int, float)):
        return bool(value)
    return default


@dataclass
class PrivacyConfig:
    redact_secrets: bool = True
    allow_packet_bytes: bool = False
    max_tool_output_chars: int = 12000


@dataclass
class WiresharkConfig:
    tshark_path: Optional[str] = None
    capture_path: Optional[str] = None


@dataclass
class AppConfig:
    config_path: Path
    config_dir: Path
    base_url: str = DEFAULT_BASE_URL
    model: str = DEFAULT_MODEL
    timeout_seconds: int = 60
    max_rounds: int = 8
    max_calls_per_round: int = 8
    max_history_messages: int = 40
    max_output_chars: int = 12000
    temperature: Optional[float] = 0.1
    extra_headers: dict[str, str] = field(default_factory=dict)
    request_extras: dict[str, Any] = field(default_factory=dict)
    privacy: PrivacyConfig = field(default_factory=PrivacyConfig)
    wireshark: WiresharkConfig = field(default_factory=WiresharkConfig)
    api_keys: list[str] = field(default_factory=list)

    @property
    def api_key(self) -> Optional[str]:
        """First configured key, kept for single-key callers."""
        return self.api_keys[0] if self.api_keys else None

    def sanitized_summary(self) -> dict[str, Any]:
        """Return non-secret settings suitable for logs or diagnostics."""
        return {
            "base_url": self.base_url,
            "model": self.model,
            "timeout_seconds": self.timeout_seconds,
            "max_rounds": self.max_rounds,
            "max_history_messages": self.max_history_messages,
            "temperature": self.temperature,
            "redact_secrets": self.privacy.redact_secrets,
            "allow_packet_bytes": self.privacy.allow_packet_bytes,
            "tshark_path": self.wireshark.tshark_path,
            "has_api_key": bool(self.api_keys),
            "api_key_count": len(self.api_keys),
        }


def _load_extra_headers(raw: Any) -> dict[str, str]:
    if not isinstance(raw, dict):
        return {}
    headers: dict[str, str] = {}
    for key, value in raw.items():
        if not isinstance(key, str) or not isinstance(value, (str, int, float)):
            continue
        key = key.strip()
        if not key or any(ch in key for ch in "\r\n"):
            continue
        value = str(value).replace("\r", "").replace("\n", "")
        headers[key] = value
    return headers


def load_config(path: str | Path) -> AppConfig:
    config_path = Path(path).expanduser().resolve()
    config_dir = config_path.parent
    if not config_path.is_file():
        raise ConfigError(f"Configuration file not found: {config_path}")

    try:
        raw = json.loads(config_path.read_text(encoding="utf-8-sig"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ConfigError(f"Could not read configuration file: {exc}") from exc
    if not isinstance(raw, dict):
        raise ConfigError("Configuration root must be a JSON object.")

    base_url = str(raw.get("base_url") or DEFAULT_BASE_URL).strip().rstrip("/")
    if not (base_url.lower().startswith("https://") or is_local_base_url(base_url)):
        raise ConfigError("base_url must use HTTPS (or localhost for a local model).")
    model = str(raw.get("model") or "").strip()
    if not model:
        raise ConfigError("model is required in config.json.")

    privacy_raw = raw.get("privacy") if isinstance(raw.get("privacy"), dict) else {}
    wireshark_raw = raw.get("wireshark") if isinstance(raw.get("wireshark"), dict) else {}

    temperature: Optional[float]
    if raw.get("temperature") is None:
        temperature = None
    else:
        temperature = _as_float(raw.get("temperature"), 0.1, 0.0, 2.0)

    config = AppConfig(
        config_path=config_path,
        config_dir=config_dir,
        base_url=base_url,
        model=model,
        timeout_seconds=_as_int(raw.get("timeout_seconds"), 60, 5, 180),
        max_rounds=_as_int(raw.get("max_rounds"), 8, 1, 20),
        max_calls_per_round=_as_int(raw.get("max_calls_per_round"), 8, 1, 20),
        max_history_messages=_as_int(raw.get("max_history_messages"), 40, 8, 300),
        max_output_chars=_as_int(raw.get("max_output_chars"), 12000, 1000, 60000),
        temperature=temperature,
        extra_headers=_load_extra_headers(raw.get("extra_headers")),
        request_extras=raw.get("request_extras") if isinstance(raw.get("request_extras"), dict) else {},
        privacy=PrivacyConfig(
            redact_secrets=_as_bool(privacy_raw.get("redact_secrets"), True),
            allow_packet_bytes=_as_bool(privacy_raw.get("allow_packet_bytes"), False),
            max_tool_output_chars=_as_int(privacy_raw.get("max_tool_output_chars"), 12000, 1000, 60000),
        ),
        wireshark=WiresharkConfig(
            tshark_path=str(wireshark_raw.get("tshark_path") or "").strip() or None,
            capture_path=str(wireshark_raw.get("capture_path") or "").strip() or None,
        ),
    )
    config.api_keys = load_api_keys(config_dir, required=False)
    return config


def parse_api_keys(text: str) -> list[str]:
    """Split comma/semicolon/newline-separated keys and remove duplicates.

    Order is preserved so the first key stays the preferred key.  API keys do
    not normally contain these separators, which keeps the format simple enough
    to enter through setup.ps1 or an environment variable.
    """
    keys: list[str] = []
    seen: set[str] = set()
    for part in API_KEY_SEPARATOR_RE.split(text or ""):
        key = part.strip()
        if key and key not in seen:
            seen.add(key)
            keys.append(key)
    return keys


def load_api_keys(config_dir: Path, required: bool = False) -> list[str]:
    """Load one or more keys from the environment or a DPAPI-protected file.

    ``WIRESHARK_AI_API_KEYS`` takes precedence, with the legacy single-key
    ``WIRESHARK_AI_API_KEY`` variable kept as a fallback.  Keys are never read
    from config.json, so they cannot be committed with the rest of the settings.
    On Windows the setup script stores them (newline-separated) in a DPAPI blob
    readable only by the current Windows user.
    """
    env_keys = parse_api_keys(os.environ.get(ENV_API_KEYS, ""))
    if not env_keys:
        env_keys = parse_api_keys(os.environ.get(ENV_API_KEY, ""))
    if env_keys:
        return env_keys

    key_file = config_dir / "api_key.dpapi"
    if key_file.is_file():
        try:
            from .dpapi import decrypt_dpapi_hex

            text = key_file.read_text(encoding="ascii", errors="strict").strip()
            keys = parse_api_keys(decrypt_dpapi_hex(text))
            if keys:
                return keys
        except Exception as exc:  # noqa: BLE001 - sanitize message below
            if required:
                raise ConfigError(
                    "The stored API key could not be decrypted. Re-run setup.ps1 "
                    "as the same Windows user that installed the assistant."
                ) from exc
            return []

    # A plaintext key file is deliberately NOT supported.  Users can export an
    # environment variable for portable/CI use instead.
    if required:
        raise ConfigError(
            "No API key configured. Run setup.ps1 or set "
            f"{ENV_API_KEYS} (or {ENV_API_KEY}) in the environment."
        )
    return []


def load_api_key(config_dir: Path, required: bool = False) -> Optional[str]:
    """Backward-compatible single-key helper returning the first key."""
    keys = load_api_keys(config_dir, required=required)
    return keys[0] if keys else None


def resolve_capture_path(config: AppConfig) -> Optional[Path]:
    """Return the explicitly configured capture path, if any."""
    explicit = os.environ.get(ENV_CAPTURE, "").strip() or (config.wireshark.capture_path or "").strip()
    if not explicit:
        return None
    candidate = Path(explicit).expanduser()
    if candidate.is_file():
        return candidate.resolve()
    return None
