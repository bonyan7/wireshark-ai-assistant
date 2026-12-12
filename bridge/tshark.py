from __future__ import annotations

import re
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Optional

from .errors import ToolError
from .redact import redact_text, truncate_text

FIELD_RE = re.compile(r"^[A-Za-z0-9_.]+$")
PROTOCOLS = {"eth", "ip", "ipv6", "tcp", "udp"}

DEFAULT_FIELDS = [
    "frame.number",
    "frame.time_relative",
    "ip.src",
    "ip.dst",
    "ipv6.src",
    "ipv6.dst",
    "_ws.col.Protocol",
    "_ws.col.Info",
    "frame.len",
]

STAT_MAP = {
    "protocol_hierarchy": "io,phs",
    "expert": "expert",
    "dns_tree": "dns,tree",
    "http_tree": "http,tree",
    "http_stat": "http,stat",
    "dhcp_stat": "dhcp,stat",
}

FOLLOW_PROTOCOLS = {"tcp", "udp", "tls", "http", "http2", "quic"}


def _creation_flags() -> int:
    if sys.platform == "win32":
        return 0x08000000  # CREATE_NO_WINDOW
    return 0


@dataclass
class CommandResult:
    returncode: int
    stdout: str
    stderr: str


class TsharkRunner:
    """Run a narrow, validated set of TShark operations against one capture.

    No command accepts a raw shell string.  All arguments are passed as a list
    to subprocess, and paths/field names/filters are validated here.
    """

    def __init__(
        self,
        tshark: Path,
        capture: Optional[Path],
        redact: bool = True,
        max_output_chars: int = 12000,
        allow_packet_bytes: bool = False,
    ) -> None:
        self.tshark = tshark
        self.capture = capture
        self.redact = redact
        self.max_output_chars = max_output_chars
        self.allow_packet_bytes = allow_packet_bytes
        self._filter_cache: dict[str, tuple[bool, str]] = {}

    def _require_capture(self) -> Path:
        if not self.capture or not self.capture.is_file():
            raise ToolError(
                "No open capture file was found. Open a pcap/pcapng file in Wireshark "
                "or set wireshark.capture_path in config.json."
            )
        return self.capture

    def _run(self, args: list[str], timeout: int = 45) -> CommandResult:
        try:
            completed = subprocess.run(
                args,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout,
                creationflags=_creation_flags(),
            )
        except subprocess.TimeoutExpired as exc:
            raise ToolError(f"TShark timed out after {timeout}s.") from exc
        except OSError as exc:
            raise ToolError(f"Could not start TShark: {exc}") from exc
        return CommandResult(completed.returncode, completed.stdout or "", completed.stderr or "")

    def _clean(self, text: str) -> str:
        return truncate_text(redact_text(text, self.redact), self.max_output_chars)

    def _fail(self, result: CommandResult, action: str) -> ToolError:
        detail = (result.stderr or result.stdout or "unknown error").strip()
        detail = redact_text(detail, self.redact)
        return ToolError(f"{action} failed: {detail[:1500]}")

    def validate_filter(self, display_filter: str) -> tuple[bool, str]:
        capture = self._require_capture()
        value = (display_filter or "").strip()
        if value in self._filter_cache:
            return self._filter_cache[value]
        if len(value) > 4000:
            return False, "Display filter is too long."
        command = [
            str(self.tshark),
            "-r",
            str(capture),
            "-Y",
            value or "frame",
            "-c",
            "1",
            "-T",
            "fields",
            "-e",
            "frame.number",
        ]
        result = self._run(command, timeout=30)
        if result.returncode != 0:
            message = (result.stderr or result.stdout or "invalid display filter").strip()
            answer = (False, redact_text(message, self.redact)[:1500])
            self._filter_cache[value] = answer
            return answer
        self._filter_cache[value] = (True, "")
        return True, ""

    def list_packets(
        self,
        display_filter: Optional[str],
        fields: Optional[list[str]],
        limit: int,
    ) -> dict[str, Any]:
        capture = self._require_capture()
        filter_value = (display_filter or "").strip()
        if filter_value:
            valid, error = self.validate_filter(filter_value)
            if not valid:
                raise ToolError(f"Invalid display filter: {error}")

        selected_fields = fields or list(DEFAULT_FIELDS)
        if len(selected_fields) > 12:
            raise ToolError("At most 12 fields may be requested at once.")
        for field in selected_fields:
            if not isinstance(field, str) or not FIELD_RE.match(field):
                raise ToolError(f"Invalid field name: {field!r}")
        limit = max(1, min(int(limit), 100))

        command = [
            str(self.tshark),
            "-r",
            str(capture),
        ]
        if filter_value:
            command += ["-Y", filter_value]
        command += [
            "-T",
            "fields",
            "-E",
            "header=y",
            "-E",
            "separator=/t",
            "-E",
            "quote=d",
            "-E",
            "occurrence=f",
            "-E",
            "aggregator=,",
        ]
        for field in selected_fields:
            command += ["-e", field]
        command += ["-c", str(limit)]
        result = self._run(command)
        if result.returncode != 0:
            raise self._fail(result, "Packet listing")
        rows = [line for line in result.stdout.splitlines() if line != ""]
        return {
            "ok": True,
            "content_type": "tsv",
            "row_count": max(0, len(rows) - 1),
            "limit": limit,
            "fields": selected_fields,
            "data": self._clean("\n".join(rows)),
        }

    def field_values(
        self,
        field: str,
        display_filter: Optional[str],
        limit: int = 30,
        scan_limit: int = 5000,
    ) -> dict[str, Any]:
        """Return the most common values of one field, with occurrence counts."""
        capture = self._require_capture()
        if not isinstance(field, str) or not FIELD_RE.match(field):
            raise ToolError(f"Invalid field name: {field!r}")
        limit = max(1, min(int(limit), 100))
        scan_limit = max(1, min(int(scan_limit), 20000))
        filter_value = (display_filter or "").strip()
        if filter_value:
            valid, error = self.validate_filter(filter_value)
            if not valid:
                raise ToolError(f"Invalid display filter: {error}")

        command = [str(self.tshark), "-r", str(capture)]
        if filter_value:
            command += ["-Y", filter_value]
        command += [
            "-T",
            "fields",
            "-e",
            field,
            "-c",
            str(scan_limit),
        ]
        result = self._run(command, timeout=60)
        if result.returncode != 0:
            raise self._fail(result, "Field value extraction")

        counts: dict[str, int] = {}
        for line in result.stdout.splitlines():
            value = line.strip()
            if not value:
                continue
            counts[value] = counts.get(value, 0) + 1
        ordered = sorted(counts.items(), key=lambda item: (-item[1], item[0].lower()))
        shown = ordered[:limit]
        width = max((len(str(count)) for _, count in shown), default=1)
        lines = [f"{'count'.rjust(width)}  value"]
        lines += [f"{str(count).rjust(width)}  {value}" for value, count in shown]
        return {
            "ok": True,
            "content_type": "text",
            "field": field,
            "scanned_packets": min(scan_limit, sum(counts.values())),
            "distinct_values_seen": len(counts),
            "data": self._clean("\n".join(lines)),
        }

    def packet_details(
        self,
        frame_number: int,
        include_bytes: bool = False,
        max_chars: int = 12000,
    ) -> dict[str, Any]:
        capture = self._require_capture()
        frame_number = int(frame_number)
        if frame_number < 1:
            raise ToolError("frame_number must be a positive integer.")
        if include_bytes and not self.allow_packet_bytes:
            raise ToolError(
                "Raw packet bytes are disabled in config.json "
                "(privacy.allow_packet_bytes=false)."
            )
        command = [
            str(self.tshark),
            "-r",
            str(capture),
            "-Y",
            f"frame.number == {frame_number}",
            "-V",
        ]
        if include_bytes:
            command.append("-x")
        result = self._run(command)
        if result.returncode != 0:
            raise self._fail(result, "Packet detail extraction")
        if not result.stdout.strip():
            raise ToolError(f"Frame {frame_number} was not found.")
        limit = max(500, min(int(max_chars), self.max_output_chars))
        text = truncate_text(redact_text(result.stdout, self.redact), limit)
        return {
            "ok": True,
            "content_type": "text",
            "frame": frame_number,
            "data": text,
        }

    def capture_info(self) -> dict[str, Any]:
        capture = self._require_capture()
        capinfos = self.tshark.with_name("capinfos.exe" if sys.platform == "win32" else "capinfos")
        if not capinfos.is_file():
            raise ToolError("capinfos was not found next to tshark.")
        result = self._run(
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
            timeout=30,
        )
        if result.returncode != 0:
            raise self._fail(result, "Capture information")
        return {
            "ok": True,
            "content_type": "tsv",
            "data": self._clean(result.stdout),
        }

    def protocol_hierarchy(self, display_filter: Optional[str] = None) -> dict[str, Any]:
        return self._stat("io,phs", display_filter)

    def expert_info(self, display_filter: Optional[str] = None) -> dict[str, Any]:
        return self._stat("expert", display_filter)

    def statistic(self, kind: str, display_filter: Optional[str] = None) -> dict[str, Any]:
        if kind not in STAT_MAP:
            raise ToolError(f"Unsupported statistic: {kind}")
        return self._stat(STAT_MAP[kind], display_filter)

    def _stat(self, statistic: str, display_filter: Optional[str]) -> dict[str, Any]:
        capture = self._require_capture()
        filter_value = (display_filter or "").strip()
        if filter_value:
            valid, error = self.validate_filter(filter_value)
            if not valid:
                raise ToolError(f"Invalid display filter: {error}")
        command = [str(self.tshark), "-r", str(capture)]
        if filter_value:
            command += ["-Y", filter_value]
        command += ["-q", "-z", statistic]
        result = self._run(command, timeout=60)
        if result.returncode != 0:
            raise self._fail(result, f"Statistic {statistic}")
        return {
            "ok": True,
            "content_type": "text",
            "statistic": statistic,
            "data": self._clean(result.stdout),
        }

    def conversations(self, protocol: str, display_filter: Optional[str] = None) -> dict[str, Any]:
        if protocol not in PROTOCOLS:
            raise ToolError(f"Unsupported conversation protocol: {protocol}")
        return self._stat(f"conv,{protocol}", display_filter)

    def endpoints(self, protocol: str, display_filter: Optional[str] = None) -> dict[str, Any]:
        if protocol not in PROTOCOLS:
            raise ToolError(f"Unsupported endpoint protocol: {protocol}")
        return self._stat(f"endpoints,{protocol}", display_filter)

    def follow_stream(self, protocol: str, stream: int) -> dict[str, Any]:
        capture = self._require_capture()
        if protocol not in FOLLOW_PROTOCOLS:
            raise ToolError(f"Unsupported follow protocol: {protocol}")
        stream = int(stream)
        if stream < 0:
            raise ToolError("stream must be zero or greater.")
        result = self._run(
            [
                str(self.tshark),
                "-r",
                str(capture),
                "-q",
                "-z",
                f"follow,{protocol},ascii,{stream}",
            ],
            timeout=60,
        )
        if result.returncode != 0:
            raise self._fail(result, "Follow stream")
        if not result.stdout.strip():
            raise ToolError(f"No {protocol} stream {stream} was found.")
        return {
            "ok": True,
            "content_type": "text",
            "protocol": protocol,
            "stream": stream,
            "data": self._clean(result.stdout),
        }

    def io_stat(self, interval: int, display_filter: Optional[str] = None) -> dict[str, Any]:
        interval = int(interval)
        if interval < 1 or interval > 300:
            raise ToolError("interval must be between 1 and 300 seconds.")
        return self._stat(f"io,stat,{interval}", display_filter)
