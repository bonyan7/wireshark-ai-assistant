from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from .config import ENV_CAPTURE, AppConfig, resolve_capture_path


@dataclass
class CaptureDiscovery:
    path: Optional[Path]
    source: str
    confidence: str
    detail: str = ""


def _creation_flags() -> int:
    if sys.platform == "win32":
        return 0x08000000  # CREATE_NO_WINDOW
    return 0


def _run_hidden(args: list[str], timeout: int = 10) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        args,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        creationflags=_creation_flags(),
    )


def find_tshark(config: AppConfig) -> Optional[Path]:
    explicit = (config.wireshark.tshark_path or "").strip()
    if explicit:
        candidate = Path(explicit).expanduser()
        if candidate.is_file():
            return candidate.resolve()

    found = shutil.which("tshark")
    if found:
        return Path(found).resolve()

    candidates: list[Path] = []
    if sys.platform == "win32":
        for env_name in ("ProgramFiles", "ProgramFiles(x86)"):
            root = os.environ.get(env_name)
            if root:
                candidates.append(Path(root) / "Wireshark" / "tshark.exe")
        local = os.environ.get("LOCALAPPDATA")
        if local:
            candidates.append(Path(local) / "Programs" / "Wireshark" / "tshark.exe")
        # If Wireshark is running from a non-standard location, use its sibling.
        try:
            ps = _run_hidden(
                [
                    "powershell",
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    "(Get-Process -Name wireshark -ErrorAction SilentlyContinue | "
                    "Where-Object { $_.Path } | Select-Object -First 1 -ExpandProperty Path)",
                ]
            )
            exe = ps.stdout.strip().splitlines()[0].strip() if ps.stdout.strip() else ""
            if exe:
                candidates.append(Path(exe).parent / "tshark.exe")
        except (OSError, subprocess.SubprocessError):
            pass

    for candidate in candidates:
        if candidate.is_file():
            return candidate.resolve()
    return None


def find_capinfos(tshark: Optional[Path]) -> Optional[Path]:
    if tshark:
        candidate = tshark.with_name("capinfos.exe")
        if candidate.is_file():
            return candidate
    found = shutil.which("capinfos")
    if found:
        return Path(found).resolve()
    if sys.platform == "win32":
        for env_name in ("ProgramFiles", "ProgramFiles(x86)"):
            root = os.environ.get(env_name)
            if root:
                candidate = Path(root) / "Wireshark" / "capinfos.exe"
                if candidate.is_file():
                    return candidate
    return None


def _recent_files_windows() -> list[Path]:
    appdata = os.environ.get("APPDATA")
    if not appdata:
        return []
    recent = Path(appdata) / "Wireshark" / "recent_common"
    if not recent.is_file():
        return []
    result: list[Path] = []
    try:
        text = recent.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    for line in text.splitlines():
        prefix = "recent.capture_file:"
        if not line.startswith(prefix):
            continue
        value = line[len(prefix) :].strip()
        if value:
            result.append(Path(value))
    return result


def _recent_files_other() -> list[Path]:
    candidates = [
        Path.home() / ".config" / "wireshark" / "recent_common",
        Path.home() / ".wireshark" / "recent_common",
    ]
    for recent in candidates:
        if not recent.is_file():
            continue
        result: list[Path] = []
        try:
            for line in recent.read_text(encoding="utf-8", errors="replace").splitlines():
                prefix = "recent.capture_file:"
                if line.startswith(prefix):
                    value = line[len(prefix) :].strip()
                    if value:
                        result.append(Path(value))
        except OSError:
            continue
        if result:
            return result
    return []


def _wireshark_window_titles() -> list[str]:
    if sys.platform != "win32":
        return []
    command = (
        "Get-Process -Name wireshark -ErrorAction SilentlyContinue | "
        "Where-Object { $_.MainWindowTitle } | ForEach-Object { $_.MainWindowTitle }"
    )
    try:
        result = _run_hidden(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", command],
            timeout=8,
        )
    except (OSError, subprocess.SubprocessError):
        return []
    return [line.strip() for line in result.stdout.splitlines() if line.strip()]


def _path_from_title(title: str) -> Optional[Path]:
    # A title may be "[*]file.pcap", "file.pcap [profile]", or a full path.
    cleaned = title.replace("[*]", "").strip()
    if cleaned.lower().endswith("wireshark") or "wireshark network analyzer" in cleaned.lower():
        return None
    direct = Path(cleaned)
    try:
        if direct.is_file():
            return direct.resolve()
    except OSError:
        pass
    return None


def discover_capture(config: AppConfig) -> CaptureDiscovery:
    explicit = resolve_capture_path(config)
    if explicit:
        source = "environment" if os.environ.get(ENV_CAPTURE) else "config"
        return CaptureDiscovery(explicit, source, "high", "Explicit capture path.")

    recent = _recent_files_windows() if sys.platform == "win32" else _recent_files_other()
    titles = _wireshark_window_titles()

    # Prefer the file whose basename appears in a Wireshark title.
    for title in titles:
        direct = _path_from_title(title)
        if direct:
            return CaptureDiscovery(direct, "window-title", "high", f"Matched window title: {title}")
        lowered = title.lower()
        matches = [p for p in recent if p.name.lower() and p.name.lower() in lowered]
        if matches:
            match = matches[-1]
            if match.is_file():
                return CaptureDiscovery(match.resolve(), "window-title", "high", f"Matched window title: {title}")

    if titles and not any("wireshark network analyzer" in t.lower() for t in titles):
        return CaptureDiscovery(None, "none", "low", "A Wireshark window is open but its capture path could not be identified.")

    # No usable title: use the most recent capture as a low-confidence fallback.
    # This is better than sending a request with no context, but the prompt tells
    # the model to state the uncertainty rather than invent facts.
    for candidate in reversed(recent):
        try:
            if candidate.is_file():
                return CaptureDiscovery(
                    candidate.resolve(),
                    "recent-files",
                    "low",
                    "Capture was inferred from the most recent Wireshark file list; verify it is the open file.",
                )
        except OSError:
            continue
    return CaptureDiscovery(None, "none", "low", "No capture file found. Open a capture in Wireshark.")


def capture_metadata(capinfos: Optional[Path], capture: Optional[Path]) -> dict[str, object]:
    if not capinfos or not capture or not capture.is_file():
        return {"available": False}
    try:
        result = _run_hidden(
            [
                str(capinfos),
                "-M",
                "-T",
                "-R",
                "-c",
                "-s",
                "-u",
                "-a",
                "-e",
                str(capture),
            ],
            timeout=20,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return {"available": False, "error": str(exc)}
    if result.returncode != 0:
        return {"available": False, "error": (result.stderr or "capinfos failed").strip()[:500]}
    lines = [line for line in result.stdout.splitlines() if line.strip()]
    if len(lines) < 2:
        return {"available": False}
    headers = lines[0].split("\t")
    values = lines[1].split("\t")
    info: dict[str, object] = {"available": True}
    mapping = {
        "Number of packets": "packets",
        "File size (bytes)": "bytes",
        "Capture duration (seconds)": "duration_seconds",
        "Start time": "start_time",
        "End time": "end_time",
    }
    for header, value in zip(headers, values):
        key = mapping.get(header.strip())
        if not key:
            continue
        if key in {"packets", "bytes"}:
            try:
                info[key] = int(value.strip())
            except ValueError:
                info[key] = value.strip()
        elif key == "duration_seconds":
            try:
                info[key] = float(value.strip())
            except ValueError:
                info[key] = value.strip()
        else:
            info[key] = value.strip()
    return info


def describe_discovery(discovery: CaptureDiscovery, metadata: dict[str, object]) -> str:
    parts = [
        f"path={discovery.path}" if discovery.path else "path=<none>",
        f"source={discovery.source}",
        f"confidence={discovery.confidence}",
    ]
    if discovery.detail:
        parts.append(f"detail={discovery.detail}")
    if metadata.get("available"):
        parts.append(f"packets={metadata.get('packets')}")
        parts.append(f"duration_seconds={metadata.get('duration_seconds')}")
    return ", ".join(parts)


def json_summary(discovery: CaptureDiscovery, metadata: dict[str, object]) -> str:
    return json.dumps(
        {
            "capture_path": str(discovery.path) if discovery.path else None,
            "capture_source": discovery.source,
            "capture_confidence": discovery.confidence,
            "capture_detail": discovery.detail,
            "metadata": metadata,
        },
        ensure_ascii=False,
    )
