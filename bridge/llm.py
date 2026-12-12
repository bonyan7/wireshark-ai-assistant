"""Minimal OpenAI-compatible chat-completions client (standard library only).

Works with OpenAI, OpenRouter, DeepSeek, Groq, Google's OpenAI-compatible
endpoint, Ollama, and similar services.  The client never logs request headers
and strips every configured API key from the error messages it produces.  If a
key is rejected or out of quota, the next configured key is tried automatically.
"""

from __future__ import annotations

import json
import socket
import time
import urllib.error
import urllib.request
from typing import Any, Callable, Optional, Sequence

from .config import AppConfig, parse_api_keys
from .errors import BridgeError
from .redact import redact_text, truncate_text

RETRYABLE_STATUS = {408, 409, 425, 500, 502, 503, 504}
KEY_FAILURE_STATUS = {401, 402, 403, 429}
QUOTA_HINTS = (
    "quota",
    "insufficient",
    "billing",
    "credit",
    "exhausted",
    "resource_exhausted",
    "resource exhausted",
    "rate limit",
    "rate_limit",
    "too many requests",
)
AUTH_HINTS = (
    "api key not valid",
    "api_key_invalid",
    "invalid api key",
    "invalid_api_key",
    "incorrect api key",
    "api key expired",
    "unauthorized",
    "permission denied",
)
# Gemini answers a bad key with HTTP 400 and a generic message such as
# "Please pass a valid API key".  Treat any mention of an API key together
# with one of these words as a key problem, so failover still works.
KEY_PROBLEM_WORDS = (
    "valid",
    "invalid",
    "expired",
    "missing",
    "required",
    "not found",
    "denied",
    "unauthorized",
    "permission",
)
KEY_FAILURE_HINTS = QUOTA_HINTS + AUTH_HINTS
MAX_RESPONSE_BYTES = 8 * 1024 * 1024


class LLMError(BridgeError):
    """The model endpoint could not produce a usable response."""


class _KeyFailure(LLMError):
    """The provider rejected this key or reported that its quota is exhausted."""


def endpoint_for(base_url: str) -> str:
    value = (base_url or "").strip().rstrip("/")
    if value.endswith("/chat/completions"):
        return value
    return value + "/chat/completions"


class LLMClient:
    def __init__(
        self,
        config: AppConfig,
        api_keys: Optional[str | Sequence[str]] = None,
        *,
        start_index: int = 0,
        on_key_change: Optional[Callable[[int], None]] = None,
    ) -> None:
        self.config = config
        if api_keys is None:
            api_keys = config.api_keys
        if isinstance(api_keys, str):
            self.api_keys = parse_api_keys(api_keys)
        else:
            self.api_keys = parse_api_keys(
                "\n".join(item for item in api_keys if isinstance(item, str))
            )
        self.key_count = len(self.api_keys)
        self.active_index = start_index if 0 <= start_index < self.key_count else 0
        self.switched = False
        self.unusable_keys: set[int] = set()
        self.on_key_change = on_key_change
        self.url = endpoint_for(config.base_url)

    @property
    def api_key(self) -> str:
        """The key currently used for requests (empty for local endpoints)."""
        if 0 <= self.active_index < self.key_count:
            return self.api_keys[self.active_index]
        return ""

    # ------------------------------------------------------------------ helpers
    def _sanitize(self, text: str, limit: int = 4000) -> str:
        value = text or ""
        # Redact every configured key, not just the active one: an error from a
        # previous attempt may mention it.
        for key in sorted(self.api_keys, key=len, reverse=True):
            value = value.replace(key, "[REDACTED-API-KEY]")
        value = redact_text(value, True)
        return truncate_text(value, limit)

    def _headers(self) -> dict[str, str]:
        headers = {
            "Content-Type": "application/json; charset=utf-8",
            "Accept": "application/json",
            "User-Agent": "wireshark-ai-assistant/0.1",
        }
        key = self.api_key
        if key:
            headers["Authorization"] = f"Bearer {key}"
        headers.update(self.config.extra_headers)
        return headers

    def _looks_like_key_problem(self, text: str) -> bool:
        lowered = (text or "").lower()
        if any(hint in lowered for hint in KEY_FAILURE_HINTS):
            return True
        mentions_key = "api key" in lowered or "api_key" in lowered or "apikey" in lowered
        return mentions_key and any(word in lowered for word in KEY_PROBLEM_WORDS)

    def _is_key_failure(self, status: int, body: str) -> bool:
        if status in KEY_FAILURE_STATUS:
            return True
        if status == 400:
            return self._looks_like_key_problem(body)
        return False

    def _next_untried(self, tried: set[int]) -> Optional[int]:
        if self.key_count <= 0:
            return None
        for offset in range(1, self.key_count + 1):
            index = (self.active_index + offset) % self.key_count
            if index not in tried and index not in self.unusable_keys:
                return index
        return None

    def _all_keys_failed(self, last_error: LLMError) -> LLMError:
        if self.key_count <= 1:
            lead = (
                "The API key was rejected or its quota is exhausted. "
                "تحقق من المفتاح أو رصيده، أو أضف مفتاحاً احتياطياً عبر setup.ps1."
            )
        else:
            lead = (
                f"All {self.key_count} configured API keys were rejected or out of quota. "
                "تم تجربة كل مفاتيح API بدون نجاح؛ تحقق من الأرصدة أو أضف مفتاحاً جديداً."
            )
        return LLMError(f"{lead}\n{last_error}")

    def _payload(
        self,
        messages: list[dict[str, Any]],
        tools: Optional[list[dict[str, Any]]],
        tool_choice: Optional[str],
        temperature: Optional[float],
    ) -> dict[str, Any]:
        payload: dict[str, Any] = dict(self.config.request_extras)
        payload["model"] = self.config.model
        payload["messages"] = messages
        payload["stream"] = False
        if tools:
            payload["tools"] = tools
            payload["tool_choice"] = tool_choice or "auto"
        if temperature is not None:
            payload["temperature"] = temperature
        return payload

    def _http_error(self, status: int, body: str) -> LLMError:
        detail = self._sanitize(body, 3000) or "(empty response body)"
        hint = ""
        if status in {401, 403}:
            hint = " تحقق من مفتاح API وصلاحياته. / Check the API key and its permissions."
        elif status == 402:
            hint = " الرصيد غير كافٍ. / Payment required or quota exhausted."
        elif status == 404:
            hint = " تحقق من base_url واسم الموديل. / Check base_url and model name."
        elif status == 429:
            hint = " تم تجاوز الحد أو الرصيد. / Rate limit or quota exceeded."
        elif status == 400 and self._is_key_failure(status, body):
            hint = " يبدو أن الرصيد أو الحد قد انتهى. / Quota or billing limit reached."
        return LLMError(f"HTTP {status} from the model provider.{hint}\n{detail}")

    def _retry_delay(self, attempt: int, retry_after: Optional[str]) -> float:
        if retry_after:
            try:
                return max(0.0, min(float(retry_after), 10.0))
            except ValueError:
                pass
        return (1.5, 4.0, 8.0)[min(attempt, 2)]

    def _request_with_retries(self, data: bytes) -> dict[str, Any]:
        """Send one request, retrying transient failures on the same key."""
        last_error: Optional[str] = None
        for attempt in range(3):
            request = urllib.request.Request(
                self.url,
                data=data,
                headers=self._headers(),
                method="POST",
            )
            try:
                with urllib.request.urlopen(request, timeout=self.config.timeout_seconds) as response:
                    raw = response.read(MAX_RESPONSE_BYTES + 1)
            except urllib.error.HTTPError as exc:
                retry_after = exc.headers.get("Retry-After") if exc.headers else None
                try:
                    body = exc.read(32 * 1024).decode("utf-8", "replace")
                except (OSError, ValueError):
                    body = ""
                if self._is_key_failure(exc.code, body):
                    raise _KeyFailure(str(self._http_error(exc.code, body))) from None
                if exc.code in RETRYABLE_STATUS and attempt < 2:
                    time.sleep(self._retry_delay(attempt, retry_after))
                    last_error = f"HTTP {exc.code}"
                    continue
                raise self._http_error(exc.code, body) from None
            except (urllib.error.URLError, socket.timeout, TimeoutError, OSError) as exc:
                reason = getattr(exc, "reason", exc)
                last_error = self._sanitize(str(reason), 1500)
                if attempt < 2:
                    time.sleep(self._retry_delay(attempt, None))
                    continue
                raise LLMError(
                    "تعذر الاتصال بمزود النموذج. تحقق من الشبكة وbase_url. "
                    "/ Could not reach the model provider; check the network and base_url.\n"
                    + last_error
                ) from None

            if len(raw) > MAX_RESPONSE_BYTES:
                raise LLMError("The model provider returned an unexpectedly large response.")
            return self._parse_response(raw)

        raise LLMError(f"The model request failed after retries. Last error: {last_error or 'unknown'}")

    # --------------------------------------------------------------------- chat
    def chat(
        self,
        messages: list[dict[str, Any]],
        tools: Optional[list[dict[str, Any]]] = None,
        tool_choice: Optional[str] = None,
        temperature: Optional[float] = None,
    ) -> dict[str, Any]:
        """Return a normalized assistant message.

        The result contains ``role``, ``content`` (always a string) and
        ``tool_calls`` (possibly empty), plus informational ``finish_reason``
        and ``usage`` keys.  Only ``role``/``content``/``tool_calls`` should be
        sent back to the provider as part of the conversation.

        When the active key is rejected or out of quota, the next configured
        key is tried automatically.  Transient network/5xx failures are retried
        on the same key first.
        """
        if temperature is None:
            temperature = self.config.temperature
        payload = self._payload(messages, tools, tool_choice, temperature)
        try:
            data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        except (TypeError, ValueError) as exc:
            raise LLMError(f"Could not encode the model request: {exc}") from exc

        tried: set[int] = set()
        while True:
            if self.key_count:
                tried.add(self.active_index)
            try:
                return self._request_with_retries(data)
            except _KeyFailure as exc:
                self.unusable_keys.add(self.active_index)
                next_index = self._next_untried(tried)
                if next_index is None:
                    raise self._all_keys_failed(exc) from None
                self.active_index = next_index
                self.switched = True
                if self.on_key_change is not None:
                    try:
                        self.on_key_change(next_index)
                    except Exception:  # noqa: BLE001 - saving the hint must not fail the request
                        pass

    def _parse_response(self, raw: bytes) -> dict[str, Any]:
        try:
            text = raw.decode("utf-8-sig", "replace")
            payload = json.loads(text)
        except (UnicodeError, json.JSONDecodeError) as exc:
            preview = self._sanitize(raw[:1000].decode("utf-8", "replace"), 1000)
            raise LLMError(
                "The model provider returned a non-JSON response. "
                "Check base_url (it should point to an OpenAI-compatible API).\n" + preview
            ) from exc

        if not isinstance(payload, dict):
            raise LLMError("The model provider returned an unexpected JSON structure.")
        if isinstance(payload.get("error"), dict):
            message = payload["error"].get("message") or json.dumps(payload["error"], ensure_ascii=False)
            detail = self._sanitize(str(message), 2000)
            error_text = "Model provider error: " + detail
            # Some providers report quota/billing or key problems in a 200 response.
            if self._looks_like_key_problem(str(message)):
                raise _KeyFailure(error_text)
            raise LLMError(error_text)

        choices = payload.get("choices")
        if not isinstance(choices, list) or not choices:
            raise LLMError("The model provider returned no choices.")
        choice = choices[0] if isinstance(choices[0], dict) else {}
        message = choice.get("message")
        if not isinstance(message, dict):
            raise LLMError("The model provider returned no assistant message.")

        content = message.get("content")
        if isinstance(content, list):
            parts: list[str] = []
            for part in content:
                if isinstance(part, dict) and isinstance(part.get("text"), str):
                    parts.append(part["text"])
                elif isinstance(part, str):
                    parts.append(part)
            content = "".join(parts)
        elif content is None:
            content = str(message.get("refusal") or "")
        elif not isinstance(content, str):
            content = str(content)

        tool_calls: list[dict[str, Any]] = []
        raw_calls = message.get("tool_calls")
        if isinstance(raw_calls, list):
            for index, call in enumerate(raw_calls):
                if not isinstance(call, dict):
                    continue
                function = call.get("function")
                if not isinstance(function, dict):
                    continue
                name = function.get("name")
                if not isinstance(name, str) or not name.strip():
                    continue
                arguments = function.get("arguments")
                if isinstance(arguments, dict):
                    arguments = json.dumps(arguments, ensure_ascii=False)
                elif arguments is None:
                    arguments = "{}"
                elif not isinstance(arguments, str):
                    arguments = str(arguments)
                call_id = call.get("id")
                if not isinstance(call_id, str) or not call_id:
                    call_id = f"call_{index + 1}"
                tool_calls.append(
                    {
                        "id": call_id,
                        "type": "function",
                        "function": {"name": name.strip(), "arguments": arguments},
                    }
                )

        return {
            "role": "assistant",
            "content": content,
            "tool_calls": tool_calls,
            "finish_reason": choice.get("finish_reason"),
            "usage": payload.get("usage") if isinstance(payload.get("usage"), dict) else None,
        }
