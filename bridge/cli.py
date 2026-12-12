"""Command-line entry point used by the Wireshark Lua plugin and setup.ps1."""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
import traceback
from pathlib import Path
from typing import Any, Optional

from . import __version__
from .agent import Agent, load_state
from .capture import (
    CaptureDiscovery,
    capture_metadata,
    discover_capture,
    find_capinfos,
    find_tshark,
)
from .config import (
    ENV_API_KEY,
    ENV_API_KEYS,
    AppConfig,
    ConfigError,
    is_local_base_url,
    load_config,
    resolve_capture_path,
)
from .errors import AgentError, BridgeError
from .keypool import load_active_index, save_active_index
from .llm import LLMClient, LLMError
from .log import log_event
from .protocol import cleanup_old_jobs, read_json, safe_id, write_json_atomic, write_lua_response, write_lua_table
from .redact import redact_text, truncate_text
from .tshark import TsharkRunner

TMP_SUFFIX = ".tmp"
INBOX_PREFIX = "inbox-"


# --------------------------------------------------------------------------- io
def _write_response(job_dir: Path, payload: dict[str, Any]) -> None:
    data = {"protocol_version": 1, **payload}
    write_lua_response(job_dir, data)
    try:
        write_json_atomic(job_dir / "response.json", data)
    except OSError:
        pass


def _error_payload(
    job_dir: Path,
    job_id: str,
    message: str,
    detail: str = "",
    code: str = "error",
) -> dict[str, Any]:
    log_path = job_dir / "bridge.log"
    return {
        "status": "error",
        "job_id": job_id,
        "code": code,
        "message": message,
        "detail": truncate_text(redact_text(detail or "", True), 4000),
        "log_path": str(log_path),
    }


def _load_request(path: Path, data_dir: Path) -> dict[str, Any]:
    resolved = path.resolve()
    try:
        resolved.relative_to(data_dir.resolve())
    except ValueError as exc:
        raise BridgeError("The request file must be inside the assistant data directory.") from exc
    if not resolved.name.startswith(INBOX_PREFIX):
        raise BridgeError("Unexpected request file name.")
    try:
        payload = read_json(resolved)
    except (OSError, ValueError) as exc:
        raise BridgeError(f"Could not read the request: {exc}") from exc
    if not isinstance(payload, dict):
        raise BridgeError("The request must be a JSON object.")
    return payload


def _cleanup_inbox(data_dir: Path, keep_seconds: int = 24 * 3600) -> None:
    cutoff = time.time() - keep_seconds
    try:
        for child in data_dir.glob(INBOX_PREFIX + "*.json"):
            try:
                if child.is_file() and child.stat().st_mtime < cutoff:
                    child.unlink()
            except OSError:
                continue
    except OSError:
        return


# --------------------------------------------------------------------- context
def _local_api(base_url: str) -> bool:
    return is_local_base_url(base_url)


def _require_api_keys(config: AppConfig) -> None:
    if config.api_keys:
        return
    if _local_api(config.base_url):
        return
    raise ConfigError(
        "No API key configured. Run setup.ps1 as this Windows user, or set "
        f"{ENV_API_KEYS} (or the legacy {ENV_API_KEY}) in the environment. "
        "لم يتم العثور على مفتاح API؛ شغّل setup.ps1 أو اضبط متغير البيئة "
        f"{ENV_API_KEYS}."
    )


def _make_llm(config: AppConfig) -> LLMClient:
    """Build a client that starts from the last known-good key and saves switches."""
    key_count = len(config.api_keys)
    start_index = load_active_index(config.config_dir, key_count)

    def remember(index: int) -> None:
        save_active_index(config.config_dir, index, key_count)

    return LLMClient(
        config,
        config.api_keys,
        start_index=start_index,
        on_key_change=remember,
    )


def _context_from_request(payload: dict[str, Any]) -> dict[str, Any]:
    raw = payload.get("context")
    return raw if isinstance(raw, dict) else {}


def _discover_for_request(
    config: AppConfig,
    payload: dict[str, Any],
) -> CaptureDiscovery:
    raw = _context_from_request(payload)
    hint = raw.get("capture_path")
    if isinstance(hint, str) and hint.strip():
        candidate = Path(hint.strip()).expanduser()
        try:
            if candidate.is_file():
                return CaptureDiscovery(candidate.resolve(), "request", "high", "Path supplied by the plugin.")
        except OSError:
            pass
    return discover_capture(config)


def _build_context(
    config: AppConfig,
    payload: dict[str, Any],
    discovery: CaptureDiscovery,
    metadata: dict[str, object],
    tshark_available: bool,
) -> dict[str, Any]:
    raw = _context_from_request(payload)
    selected = raw.get("selected_frame")
    try:
        selected_frame = int(selected) if selected is not None else None
        if selected_frame is not None and selected_frame < 1:
            selected_frame = None
    except (TypeError, ValueError):
        selected_frame = None

    display_filter = raw.get("display_filter")
    if not isinstance(display_filter, str):
        display_filter = ""
    display_filter = display_filter.strip()[:4000]

    version = raw.get("wireshark_version")
    if not isinstance(version, str):
        version = ""

    context: dict[str, Any] = {
        "capture_path": str(discovery.path) if discovery.path else None,
        "capture_found": bool(discovery.path),
        "capture_source": discovery.source,
        "capture_confidence": discovery.confidence,
        "capture_detail": discovery.detail,
        "packets": metadata.get("packets"),
        "bytes": metadata.get("bytes"),
        "duration_seconds": metadata.get("duration_seconds"),
        "start_time": metadata.get("start_time"),
        "end_time": metadata.get("end_time"),
        "capture_metadata_available": bool(metadata.get("available")),
        "display_filter": display_filter,
        "selected_frame": selected_frame,
        "wireshark_version": version or "unknown",
        "tshark_available": tshark_available,
        "privacy": {
            "redact_secrets": bool(config.privacy.redact_secrets),
            "raw_packet_bytes_allowed": bool(config.privacy.allow_packet_bytes),
        },
        "model": config.model,
    }
    return context


def _runner_for_context(config: AppConfig, context: dict[str, Any]) -> Optional[TsharkRunner]:
    tshark = find_tshark(config)
    if tshark is None:
        return None
    capture: Optional[Path] = None
    raw_path = context.get("capture_path")
    if isinstance(raw_path, str) and raw_path:
        candidate = Path(raw_path)
        try:
            if candidate.is_file():
                capture = candidate.resolve()
        except OSError:
            capture = None
    return TsharkRunner(
        tshark=tshark,
        capture=capture,
        redact=config.privacy.redact_secrets,
        max_output_chars=config.privacy.max_tool_output_chars,
        allow_packet_bytes=config.privacy.allow_packet_bytes,
    )


# ------------------------------------------------------------------------ modes
def _run_start(data_dir: Path, job_id: str, job_dir: Path, request_path: Path, config_path: Path) -> dict[str, Any]:
    payload = _load_request(request_path, data_dir)
    try:
        write_json_atomic(job_dir / "request.json", payload)
    except OSError:
        pass
    try:
        request_path.unlink()
    except OSError:
        pass

    config = load_config(config_path)
    _require_api_keys(config)
    discovery = _discover_for_request(config, payload)
    tshark = find_tshark(config)
    metadata = capture_metadata(find_capinfos(tshark), discovery.path)
    context = _build_context(config, payload, discovery, metadata, tshark is not None)
    runner = _runner_for_context(config, context)
    llm = _make_llm(config)
    agent = Agent(config, job_dir, job_id, runner, context, llm)
    reset_history = bool(_context_from_request(payload).get("reset_history"))
    return agent.start(payload, reset_history)


def _run_resume(data_dir: Path, job_id: str, job_dir: Path, config_path: Path) -> dict[str, Any]:
    state = load_state(job_dir, job_id)
    if state.get("status") != "waiting_gui":
        raise AgentError("This job is not waiting for Wireshark actions.")
    observations_path = job_dir / "observations.json"
    observations: dict[str, Any] = {}
    if observations_path.is_file():
        try:
            raw = read_json(observations_path)
            if isinstance(raw, dict):
                observations = raw
        except (OSError, ValueError):
            observations = {}
    try:
        observations_path.unlink()
    except OSError:
        pass

    config = load_config(config_path)
    _require_api_keys(config)
    context = state.get("context") if isinstance(state.get("context"), dict) else {}
    runner = _runner_for_context(config, context)
    llm = _make_llm(config)
    agent = Agent(config, job_dir, job_id, runner, context, llm)
    return agent.resume(state, observations)


def _run_cancel(job_dir: Path, job_id: str) -> dict[str, Any]:
    state = load_state(job_dir, job_id)
    state["status"] = "cancelled"
    state["pending"] = []
    write_json_atomic(job_dir / "state.json", state)
    return {
        "status": "final",
        "job_id": job_id,
        "message": "تم إلغاء الطلب. / The request was cancelled.",
        "round": state.get("rounds"),
    }


# -------------------------------------------------------------------- utility
def _selftest(config_path: Path) -> dict[str, Any]:
    report: dict[str, Any] = {
        "version": __version__,
        "python": sys.version.split()[0],
        "python_executable": sys.executable,
        "config_path": str(config_path),
        "ok": False,
        "checks": {},
    }
    checks: dict[str, Any] = {}
    try:
        config = load_config(config_path)
        key_count = len(config.api_keys)
        active_index = load_active_index(config.config_dir, key_count)
        checks["config"] = {
            "ok": True,
            "base_url": config.base_url,
            "model": config.model,
            "has_api_key": key_count > 0,
            "api_key_count": key_count,
            "local_endpoint": _local_api(config.base_url),
        }
        tshark = find_tshark(config)
        checks["tshark"] = {"ok": tshark is not None, "path": str(tshark) if tshark else None}
        discovery = discover_capture(config)
        checks["capture"] = {
            "ok": discovery.path is not None,
            "path": str(discovery.path) if discovery.path else None,
            "source": discovery.source,
            "confidence": discovery.confidence,
        }
        data_dir = config_path.parent
        checks["data_dir"] = {"ok": data_dir.is_dir(), "path": str(data_dir)}
        checks["install_lua"] = {"ok": (data_dir / "install.lua").is_file()}
        checks["wait_vbs"] = {"ok": (data_dir / "wait_for_file.vbs").is_file()}
        if not key_count:
            detail = "missing (allowed for localhost endpoints)"
        elif key_count == 1:
            detail = "1 key configured"
        else:
            detail = f"{key_count} keys configured; active key {active_index + 1} of {key_count}"
        checks["api_key"] = {
            "ok": key_count > 0 or _local_api(config.base_url),
            "count": key_count,
            "active_index": active_index if key_count else None,
            "detail": detail,
        }
        report["ok"] = bool(
            checks["config"]["ok"]
            and checks["tshark"]["ok"]
            and checks["data_dir"]["ok"]
            and checks["api_key"]["ok"]
        )
    except ConfigError as exc:
        checks["config"] = {"ok": False, "error": str(exc)}
    report["checks"] = checks
    return report


def _emit_install(args: argparse.Namespace) -> dict[str, Any]:
    payload = {
        "schema": 1,
        "version": __version__,
        "data_dir": str(Path(args.data_dir).resolve()),
        "bridge_dir": str(Path(args.bridge_dir).resolve()),
        "pythonw": str(Path(args.pythonw).resolve()) if args.pythonw else "",
        "config_path": str(Path(args.config).resolve()),
        "wait_vbs": str(Path(args.wait_vbs).resolve()) if args.wait_vbs else "",
        "timeout_seconds": int(args.timeout),
    }
    target = Path(args.data_dir).resolve() / "install.lua"
    write_lua_table(target, payload)
    return {"ok": True, "install_lua": str(target)}


def _clear_history(config_path: Path) -> dict[str, Any]:
    path = config_path.resolve().parent / "session.json"
    try:
        path.unlink()
    except FileNotFoundError:
        pass
    except OSError as exc:
        return {"ok": False, "error": str(exc)}
    return {"ok": True, "cleared": str(path)}


# ----------------------------------------------------------------------- main
def _default_config_path() -> Path:
    appdata = os.environ.get("APPDATA", "").strip()
    base = Path(appdata) if appdata else Path.home() / "AppData" / "Roaming"
    return base / "Wireshark" / "ai_assistant" / "config.json"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="wireshark-ai-bridge",
        description="Local bridge between the Wireshark AI Assistant plugin and an OpenAI-compatible model.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("--config", type=Path, help="Path to config.json")
    parser.add_argument("--job", help="Job id created by the plugin")
    parser.add_argument("--request", type=Path, help="Path to the inbox request JSON")
    parser.add_argument("--mode", choices=("start", "resume", "cancel"), default="start")
    parser.add_argument("--selftest", action="store_true", help="Check local configuration and exit")
    parser.add_argument("--clear-history", action="store_true", help="Delete the saved conversation")
    parser.add_argument("--emit-install", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--data-dir", type=Path, help=argparse.SUPPRESS)
    parser.add_argument("--bridge-dir", type=Path, help=argparse.SUPPRESS)
    parser.add_argument("--pythonw", type=Path, help=argparse.SUPPRESS)
    parser.add_argument("--wait-vbs", type=Path, help=argparse.SUPPRESS)
    parser.add_argument("--timeout", type=int, default=330, help=argparse.SUPPRESS)
    return parser


def main(argv: Optional[list[str]] = None) -> int:
    args = build_parser().parse_args(argv)

    if args.emit_install:
        if not (args.data_dir and args.bridge_dir and args.config):
            print("--emit-install requires --data-dir, --bridge-dir and --config", file=sys.stderr)
            return 2
        try:
            print(json.dumps(_emit_install(args), ensure_ascii=False, indent=2))
            return 0
        except OSError as exc:
            print(f"Could not write install.lua: {exc}", file=sys.stderr)
            return 2

    if not args.config:
        default_config = _default_config_path()
        if default_config.is_file():
            args.config = default_config
        else:
            print("--config is required", file=sys.stderr)
            return 2

    if args.selftest:
        print(json.dumps(_selftest(args.config), ensure_ascii=False, indent=2))
        return 0

    if args.clear_history:
        print(json.dumps(_clear_history(args.config), ensure_ascii=False))
        return 0

    if not args.job:
        print("--job is required", file=sys.stderr)
        return 2
    try:
        job_id = safe_id(args.job)
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 2

    data_dir = args.config.resolve().parent
    jobs_dir = data_dir / "jobs"
    job_dir = jobs_dir / job_id
    try:
        job_dir.mkdir(parents=True, exist_ok=True)
        cleanup_old_jobs(jobs_dir)
        _cleanup_inbox(data_dir)
    except OSError as exc:
        print(f"Could not create the job directory: {exc}", file=sys.stderr)
        return 2

    log_event(job_dir, "bridge_start", mode=args.mode, version=__version__)
    try:
        if args.mode == "start":
            if not args.request:
                raise BridgeError("--request is required in start mode")
            result = _run_start(data_dir, job_id, job_dir, args.request, args.config)
            _write_response(job_dir, result)
            return 0

        if args.mode == "resume":
            result = _run_resume(data_dir, job_id, job_dir, args.config)
            _write_response(job_dir, result)
            return 0

        if args.mode == "cancel":
            result = _run_cancel(job_dir, job_id)
            _write_response(job_dir, result)
            return 0

        raise BridgeError(f"Unknown mode: {args.mode}")
    except ConfigError as exc:
        log_event(job_dir, "config_error", level="error", error=str(exc))
        _write_response(
            job_dir,
            _error_payload(
                job_dir,
                job_id,
                "إعدادات المساعد غير مكتملة. / The assistant configuration is incomplete.",
                str(exc),
                code="config",
            ),
        )
        return 0
    except LLMError as exc:
        log_event(job_dir, "llm_error", level="error", error=str(exc))
        _write_response(
            job_dir,
            _error_payload(
                job_dir,
                job_id,
                "تعذر إكمال الطلب من مزود النموذج. / The model request failed.",
                str(exc),
                code="llm",
            ),
        )
        return 0
    except (AgentError, BridgeError) as exc:
        log_event(job_dir, "agent_error", level="error", error=str(exc))
        _write_response(
            job_dir,
            _error_payload(
                job_dir,
                job_id,
                "تعذر إكمال الطلب. / The request could not be completed.",
                str(exc),
                code="agent",
            ),
        )
        return 0
    except Exception as exc:  # noqa: BLE001 - last-resort guard for the GUI plugin
        trace = traceback.format_exc()
        log_event(job_dir, "unexpected_error", level="error", error=trace)
        _write_response(
            job_dir,
            _error_payload(
                job_dir,
                job_id,
                "حدث خطأ غير متوقع في المساعد. / An unexpected assistant error occurred.",
                f"{type(exc).__name__}: {exc}",
                code="internal",
            ),
        )
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
