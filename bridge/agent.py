"""The tool-calling agent loop and per-job state machine."""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any, Optional

from .config import AppConfig
from .errors import AgentError, ToolError
from .llm import LLMClient, LLMError
from .log import log_event
from .prompts import FINAL_INSTRUCTION, build_system_prompt, build_user_message, final_fallback, looks_arabic
from .protocol import read_json, write_json_atomic
from .redact import truncate_text
from .tools import (
    GUI_TOOL_NAMES,
    LOCAL_TOOL_NAMES,
    TOOL_SCHEMAS,
    execute_local_tool,
    normalize_gui_action,
    validate_action_filter,
)
from .tshark import TsharkRunner

STATE_VERSION = 1
MAX_LOCAL_CALLS = 40
MAX_REQUEST_CHARS = 20000
MAX_HISTORY_CHARS = 20000
HISTORY_FILE = "session.json"


class Agent:
    def __init__(
        self,
        config: AppConfig,
        job_dir: Path,
        job_id: str,
        runner: Optional[TsharkRunner],
        context: dict[str, Any],
        llm: LLMClient,
    ) -> None:
        self.config = config
        self.job_dir = job_dir
        self.job_id = job_id
        self.runner = runner
        self.context = context
        self.llm = llm
        self.total_tool_budget = max(20000, config.max_output_chars * 4)
        self._state: Optional[dict[str, Any]] = None

    # ------------------------------------------------------------------ public
    def start(self, request_payload: dict[str, Any], reset_history: bool) -> dict[str, Any]:
        request_text = request_payload.get("request")
        if not isinstance(request_text, str) or not request_text.strip():
            raise AgentError("The request is empty.")
        request_text = request_text.strip()[:MAX_REQUEST_CHARS]

        history = [] if reset_history else self._load_history()
        system_prompt = build_system_prompt(_wireshark_version(self.context), self.runner is not None)
        user_message = build_user_message(request_text, self.context)

        messages: list[dict[str, Any]] = [{"role": "system", "content": system_prompt}]
        messages.extend(history)
        messages.append({"role": "user", "content": user_message})

        state: dict[str, Any] = {
            "version": STATE_VERSION,
            "job_id": self.job_id,
            "created": time.time(),
            "deadline": time.time() + 300,
            "request_text": request_text,
            "context": self.context,
            "messages": messages,
            "rounds": 0,
            "tool_chars": 0,
            "local_calls": 0,
            "pending": [],
            "status": "running",
            "final": None,
            "reset_history": bool(reset_history),
        }
        self._state = state
        self._record_key_state(state)
        self._save_state()
        log_event(
            self.job_dir,
            "job_start",
            request_chars=len(request_text),
            model=self.config.model,
            base_url=self.config.base_url,
            capture=self.context.get("capture_path"),
            key_count=getattr(self.llm, "key_count", None),
            key_index=getattr(self.llm, "active_index", None),
        )
        return self._loop()

    def resume(self, state: dict[str, Any], observations: dict[str, Any]) -> dict[str, Any]:
        self._state = state
        self._record_key_state(state)
        pending = state.get("pending")
        if not isinstance(pending, list):
            pending = []
        if not pending:
            raise AgentError("This job is not waiting for Wireshark actions.")

        obs_by_id: dict[str, dict[str, Any]] = {}
        raw_actions = observations.get("actions") if isinstance(observations, dict) else None
        if isinstance(raw_actions, list):
            for item in raw_actions:
                if isinstance(item, dict) and isinstance(item.get("call_id"), str):
                    obs_by_id[item["call_id"]] = item
        gui_context = observations.get("context") if isinstance(observations, dict) else None

        for entry in pending:
            if not isinstance(entry, dict):
                continue
            call_id = str(entry.get("call_id") or "")
            name = str(entry.get("name") or "tool")
            kind = entry.get("kind")
            if kind == "gui":
                observation = obs_by_id.get(call_id)
                if observation is None:
                    result: Any = {
                        "ok": False,
                        "error": "Wireshark did not return an observation for this action.",
                    }
                else:
                    result = {
                        "ok": bool(observation.get("ok")),
                        "detail": str(observation.get("detail") or ""),
                    }
                    if isinstance(gui_context, dict):
                        result["gui_state"] = {
                            "display_filter": gui_context.get("display_filter"),
                            "selected_frame": gui_context.get("selected_frame"),
                        }
            elif kind == "local":
                result = entry.get("result")
            else:
                result = {"ok": False, "error": str(entry.get("error") or "Action failed.")}
            self._append_tool_result(call_id, name, result)

        state["pending"] = []
        state["status"] = "running"
        self._save_state()
        log_event(self.job_dir, "job_resume", observations=len(obs_by_id))
        return self._loop()

    # ------------------------------------------------------------------- loop
    def _loop(self) -> dict[str, Any]:
        state = self._require_state()
        while True:
            if time.time() > float(state.get("deadline") or 0):
                log_event(self.job_dir, "job_timeout", level="error")
                return self._finish(
                    state,
                    final_fallback(str(state.get("request_text") or ""), "time limit exceeded"),
                    record_history=False,
                    status="error",
                )

            if int(state.get("rounds") or 0) >= self.config.max_rounds:
                return self._finalize_without_tools(state, "step limit reached")

            state["rounds"] = int(state.get("rounds") or 0) + 1
            try:
                result = self.llm.chat(state["messages"], tools=TOOL_SCHEMAS)
            except LLMError as exc:
                self._record_key_state(state, allow_failover=False)
                state["status"] = "error"
                state["error"] = str(exc)
                self._save_state()
                log_event(
                    self.job_dir,
                    "llm_error",
                    level="error",
                    error=str(exc),
                    key_index=getattr(self.llm, "active_index", None),
                )
                raise AgentError(str(exc)) from exc

            self._record_key_state(state)
            calls = result.get("tool_calls") or []
            assistant: dict[str, Any] = {
                "role": "assistant",
                "content": result.get("content") or "",
            }
            if calls:
                assistant["tool_calls"] = calls
            state["messages"].append(assistant)
            log_event(
                self.job_dir,
                "llm_turn",
                round=state["rounds"],
                tool_calls=len(calls),
                finish_reason=result.get("finish_reason"),
            )

            if not calls:
                final = str(result.get("content") or "").strip()
                if not final:
                    final = final_fallback(
                        str(state.get("request_text") or ""),
                        "the model returned an empty answer",
                    )
                return self._finish(state, final)

            entries, actions = self._handle_calls(state, calls)
            if actions:
                state["pending"] = entries
                state["status"] = "waiting_gui"
                self._save_state()
                count = len(actions)
                if looks_arabic(str(state.get("request_text") or "")):
                    message = f"جارٍ تنفيذ {count} إجراء في Wireshark…"
                else:
                    message = f"Applying {count} Wireshark action(s)…"
                return {
                    "status": "actions",
                    "message": message,
                    "actions": actions,
                    "round": state["rounds"],
                    "job_id": self.job_id,
                }

            state["status"] = "running"
            self._save_state()
            if int(state.get("tool_chars") or 0) >= self.total_tool_budget:
                return self._finalize_without_tools(state, "tool output budget reached")

    # ------------------------------------------------------------------ calls
    def _handle_calls(
        self,
        state: dict[str, Any],
        calls: list[dict[str, Any]],
    ) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        entries: list[dict[str, Any]] = []
        actions: list[dict[str, Any]] = []
        max_calls = max(1, self.config.max_calls_per_round)

        for index, call in enumerate(calls):
            call_id = str(call.get("id") or f"call_{index + 1}")
            name = "tool"
            try:
                if index >= max_calls:
                    raise ToolError(
                        f"Too many tool calls in one turn (limit {max_calls}). "
                        "Retry this call in a later turn."
                    )
                name, args = _parse_call(call)
                if name in GUI_TOOL_NAMES:
                    action = normalize_gui_action(name, args)
                    validate_action_filter(action, self.runner)
                    entries.append(
                        {
                            "call_id": call_id,
                            "name": name,
                            "kind": "gui",
                            "action": action,
                        }
                    )
                    actions.append({"call_id": call_id, **action})
                elif name in LOCAL_TOOL_NAMES:
                    local_calls = int(state.get("local_calls") or 0)
                    if local_calls >= MAX_LOCAL_CALLS:
                        raise ToolError("The analysis tool limit for this request has been reached.")
                    state["local_calls"] = local_calls + 1
                    try:
                        result = execute_local_tool(self.runner, name, args)
                    except ToolError as exc:
                        result = {"ok": False, "error": str(exc)}
                    entries.append(
                        {
                            "call_id": call_id,
                            "name": name,
                            "kind": "local",
                            "result": result,
                        }
                    )
                else:
                    raise ToolError(f"Unknown tool: {name}")
            except ToolError as exc:
                log_event(self.job_dir, "tool_error", name=name, error=str(exc))
                entries.append(
                    {
                        "call_id": call_id,
                        "name": name,
                        "kind": "error",
                        "error": str(exc),
                    }
                )

        if actions:
            # Results are appended in the original tool-call order after Wireshark
            # executes its actions, so the provider sees a valid conversation.
            return entries, actions

        for entry in entries:
            name = str(entry.get("name") or "tool")
            call_id = str(entry.get("call_id") or "")
            if entry.get("kind") == "error":
                result: Any = {"ok": False, "error": entry.get("error")}
            else:
                result = entry.get("result")
            self._append_tool_result(call_id, name, result)
        return entries, []

    def _append_tool_result(self, call_id: str, name: str, result: Any) -> None:
        state = self._require_state()
        if not isinstance(result, dict):
            result = {"ok": True, "data": result}
        try:
            text = json.dumps(result, ensure_ascii=False, default=str)
        except (TypeError, ValueError):
            text = json.dumps({"ok": False, "error": "Tool result could not be serialized."})
        remaining = self.total_tool_budget - int(state.get("tool_chars") or 0)
        if remaining <= 0:
            text = json.dumps(
                {
                    "ok": False,
                    "error": "The tool-output budget is exhausted. Give a final answer with the data already collected.",
                },
                ensure_ascii=False,
            )
        else:
            limit = min(max(1000, int(self.config.privacy.max_tool_output_chars)), remaining)
            if len(text) > limit:
                text = truncate_text(text, limit)
            state["tool_chars"] = int(state.get("tool_chars") or 0) + len(text)
        state["messages"].append(
            {
                "role": "tool",
                "tool_call_id": call_id,
                "name": name,
                "content": text,
            }
        )

    # ----------------------------------------------------------------- finish
    def _finalize_without_tools(self, state: dict[str, Any], reason: str) -> dict[str, Any]:
        instruction = FINAL_INSTRUCTION
        state["messages"].append({"role": "user", "content": instruction})
        try:
            result = self.llm.chat(state["messages"], tools=None)
            final = str(result.get("content") or "").strip()
            self._record_key_state(state)
        except LLMError as exc:
            log_event(self.job_dir, "finalize_error", level="error", error=str(exc))
            final = ""
            self._record_key_state(state, allow_failover=False)

        if not final:
            last_text = ""
            for message in reversed(state.get("messages") or []):
                if message.get("role") == "assistant" and str(message.get("content") or "").strip():
                    last_text = str(message.get("content") or "").strip()
                    break
            final = last_text or final_fallback(str(state.get("request_text") or ""), reason)

        if reason == "step limit reached":
            note = (
                "\n\n[ملاحظة: تم الوصول إلى حد خطوات التحليل؛ قد تكون النتائج غير مكتملة.]"
                if looks_arabic(str(state.get("request_text") or ""))
                else "\n\n[Note: the analysis step limit was reached; results may be incomplete.]"
            )
            final += note
        return self._finish(state, final)

    def _finish(
        self,
        state: dict[str, Any],
        final: str,
        *,
        record_history: bool = True,
        status: str = "done",
    ) -> dict[str, Any]:
        final = (final or "").strip()
        if not final:
            final = final_fallback(str(state.get("request_text") or ""), "empty final answer")
        if state.get("key_failover"):
            note = (
                "\n\n[ملاحظة: تم تبديل مفتاح API تلقائياً إلى مفتاح احتياطي يعمل.]"
                if looks_arabic(str(state.get("request_text") or ""))
                else "\n\n[Note: the assistant switched automatically to a working backup API key.]"
            )
            if note.strip() not in final:
                final = final.rstrip() + note
        state["status"] = status
        state["final"] = final
        state["pending"] = []
        self._save_state()
        if record_history:
            self._save_history(str(state.get("request_text") or ""), final, bool(state.get("reset_history")))
        log_event(
            self.job_dir,
            "job_finish",
            status=status,
            rounds=state.get("rounds"),
            answer_chars=len(final),
        )
        return {
            "status": "final" if status == "done" else "error",
            "message": final,
            "round": state.get("rounds"),
            "job_id": self.job_id,
        }

    # ---------------------------------------------------------------- history
    def _history_path(self) -> Path:
        return self.config.config_dir / HISTORY_FILE

    def _load_history(self) -> list[dict[str, str]]:
        path = self._history_path()
        if not path.is_file():
            return []
        try:
            raw = read_json(path)
        except (OSError, ValueError):
            return []
        messages = raw.get("messages") if isinstance(raw, dict) else raw
        if not isinstance(messages, list):
            return []
        clean: list[dict[str, str]] = []
        for item in messages:
            if not isinstance(item, dict):
                continue
            role = item.get("role")
            content = item.get("content")
            if role not in {"user", "assistant"} or not isinstance(content, str) or not content.strip():
                continue
            clean.append({"role": role, "content": content.strip()[:MAX_HISTORY_CHARS]})
        limit = self.config.max_history_messages
        clean = clean[-limit:]
        if clean and clean[0]["role"] != "user":
            clean = clean[1:]
        return clean

    def _save_history(self, request_text: str, final: str, reset: bool) -> None:
        path = self._history_path()
        messages: list[dict[str, str]] = []
        if not reset:
            messages = self._load_history()
        messages.append({"role": "user", "content": request_text.strip()[:MAX_HISTORY_CHARS]})
        messages.append({"role": "assistant", "content": final.strip()[:MAX_HISTORY_CHARS]})
        limit = self.config.max_history_messages
        messages = messages[-limit:]
        if messages and messages[0]["role"] != "user":
            messages = messages[1:]
        try:
            write_json_atomic(
                path,
                {"version": 1, "updated": int(time.time()), "messages": messages},
            )
        except OSError as exc:
            log_event(self.job_dir, "history_error", level="error", error=str(exc))

    # ------------------------------------------------------------------ state
    def _record_key_state(
        self, state: dict[str, Any], *, allow_failover: bool = True
    ) -> None:
        """Keep non-secret key index/count and failover flag in the job state."""
        index = getattr(self.llm, "active_index", None)
        count = getattr(self.llm, "key_count", None)
        if isinstance(index, int) and index >= 0:
            state["key_index"] = index
        if isinstance(count, int) and count > 0:
            state["key_count"] = count
        if allow_failover and getattr(self.llm, "switched", False):
            state["key_failover"] = True

    def _require_state(self) -> dict[str, Any]:
        if self._state is None:
            raise AgentError("Internal error: job state was not initialized.")
        return self._state

    def _save_state(self) -> None:
        state = self._require_state()
        try:
            write_json_atomic(self.job_dir / "state.json", state)
        except OSError as exc:
            raise AgentError(f"Could not save job state: {exc}") from exc


def _wireshark_version(context: dict[str, Any]) -> str:
    value = context.get("wireshark_version")
    return str(value) if value else "unknown"


def _parse_call(call: dict[str, Any]) -> tuple[str, dict[str, Any]]:
    function = call.get("function")
    if not isinstance(function, dict):
        raise ToolError("Malformed tool call: missing function.")
    name = function.get("name")
    if not isinstance(name, str) or not name.strip():
        raise ToolError("Malformed tool call: missing function name.")
    name = name.strip().split(".")[-1]
    arguments = function.get("arguments")
    if isinstance(arguments, dict):
        args = arguments
    elif isinstance(arguments, str):
        if not arguments.strip():
            args = {}
        else:
            try:
                args = json.loads(arguments)
            except json.JSONDecodeError as exc:
                raise ToolError(f"Tool arguments are not valid JSON: {exc}") from None
    else:
        raise ToolError("Malformed tool call: arguments must be a JSON object.")
    if not isinstance(args, dict):
        raise ToolError("Tool arguments must be a JSON object.")
    return name, args


def load_state(job_dir: Path, job_id: str) -> dict[str, Any]:
    path = job_dir / "state.json"
    try:
        state = read_json(path)
    except (OSError, ValueError) as exc:
        raise AgentError(f"Could not read the job state: {exc}") from exc
    if not isinstance(state, dict) or state.get("version") != STATE_VERSION:
        raise AgentError("Unsupported job state format.")
    if str(state.get("job_id") or "") != job_id:
        raise AgentError("The job state belongs to a different request.")
    return state
