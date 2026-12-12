"""Tool registry for the assistant.

There are two kinds of tools:

* GUI tools are validated here and then returned to the Lua plugin, which is
  the only component allowed to touch the Wireshark GUI.
* Analysis tools run TShark locally in the bridge and return bounded text.

The model can only call names listed in ``TOOL_SCHEMAS``.  No tool accepts a
shell command, an arbitrary file path, or an arbitrary URL.
"""

from __future__ import annotations

from typing import Any, Optional

from .errors import ToolError
from .tshark import FIELD_RE, FOLLOW_PROTOCOLS, PROTOCOLS, TsharkRunner, ToolError as _TsharkToolError

MAX_FILTER_CHARS = 4000
GUI_PROTOCOLS = tuple(sorted(PROTOCOLS))
STREAM_PROTOCOLS = tuple(sorted(FOLLOW_PROTOCOLS))
STATISTIC_KINDS = ("dns_tree", "http_tree", "http_stat", "dhcp_stat")


def _object(properties: dict[str, Any], required: Optional[list[str]] = None) -> dict[str, Any]:
    schema: dict[str, Any] = {
        "type": "object",
        "properties": properties,
        "additionalProperties": False,
    }
    if required:
        schema["required"] = required
    return schema


def _fn(name: str, description: str, parameters: dict[str, Any]) -> dict[str, Any]:
    return {
        "type": "function",
        "function": {
            "name": name,
            "description": description,
            "parameters": parameters,
        },
    }


_FILTER_PROP = {
    "type": "string",
    "description": (
        "Wireshark display filter, for example 'tcp.port == 443 && ip.addr == 10.0.0.5'. "
        "Use English field names. Leave empty to mean all packets."
    ),
}

GUI_TOOL_SCHEMAS = [
    _fn(
        "apply_display_filter",
        "Apply a display filter in the Wireshark filter toolbar. This changes what the user sees. "
        "Use after validating the filter logic; the bridge checks syntax when a capture is available.",
        _object({"filter": _FILTER_PROP}, ["filter"]),
    ),
    _fn(
        "clear_display_filter",
        "Clear the Wireshark display filter and show all packets again.",
        _object({}),
    ),
    _fn(
        "isolate_packet",
        "Show exactly one frame by applying the display filter 'frame.number == N'. "
        "Wireshark's Lua API cannot select/scroll to a frame, so this is the supported way to focus one packet.",
        _object(
            {
                "frame_number": {
                    "type": "integer",
                    "minimum": 1,
                    "description": "Frame number shown in the packet list.",
                }
            },
            ["frame_number"],
        ),
    ),
    _fn(
        "colorize_packets",
        "Apply a temporary Wireshark coloring rule (slots 1-10) to packets matching a display filter. "
        "Useful for highlighting suspicious or interesting traffic.",
        _object(
            {
                "filter": _FILTER_PROP,
                "color_slot": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 10,
                    "description": "Temporary color slot. Different slots have different background colors.",
                },
            },
            ["filter", "color_slot"],
        ),
    ),
    _fn(
        "clear_color_slot",
        "Clear one temporary Wireshark coloring rule by slot number (1-10).",
        _object(
            {
                "color_slot": {"type": "integer", "minimum": 1, "maximum": 10},
            },
            ["color_slot"],
        ),
    ),
    _fn(
        "clear_all_color_slots",
        "Clear all ten temporary Wireshark coloring rule slots.",
        _object({}),
    ),
    _fn(
        "reload_capture",
        "Reload the current capture file in Wireshark and reapply the current display filter. "
        "Useful after the file changes on disk.",
        _object({}),
    ),
    _fn(
        "redissect_capture",
        "Ask Wireshark to redissect all packets (Analyze -> Reload as File Format/Capture). "
        "Useful after changing dissector settings or profiles.",
        _object({}),
    ),
    _fn(
        "copy_to_clipboard",
        "Copy a short text (for example a display filter or a summary) to the Windows clipboard.",
        _object(
            {
                "text": {
                    "type": "string",
                    "description": "Text to copy. Keep it under 50,000 characters.",
                }
            },
            ["text"],
        ),
    ),
]

LOCAL_TOOL_SCHEMAS = [
    _fn(
        "get_capture_info",
        "Get capture file metadata: packet count, file size, duration, start/end time, and file path.",
        _object({}),
    ),
    _fn(
        "list_packets",
        "List packet summaries matching a display filter (at most 100 rows). "
        "Returns tab-separated rows with a header. Use small limits and only the fields you need.",
        _object(
            {
                "display_filter": _FILTER_PROP,
                "limit": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 100,
                    "description": "Maximum rows to return. Prefer 20-50.",
                },
                "fields": {
                    "type": "array",
                    "maxItems": 12,
                    "items": {"type": "string"},
                    "description": (
                        "Wireshark field names, e.g. frame.number, frame.time_relative, ip.src, "
                        "ip.dst, tcp.srcport, tcp.dstport, tcp.flags.str, _ws.col.Protocol, "
                        "_ws.col.Info. Defaults to a standard summary."
                    ),
                },
            },
            [],
        ),
    ),
    _fn(
        "get_packet_details",
        "Get the full protocol tree of one frame as text (the same detail Wireshark shows in the "
        "packet details pane). Use sparingly because the output can be large.",
        _object(
            {
                "frame_number": {"type": "integer", "minimum": 1},
                "include_bytes": {
                    "type": "boolean",
                    "description": "Include a hex/ASCII dump. Disabled by default in privacy settings.",
                    "default": False,
                },
            },
            ["frame_number"],
        ),
    ),
    _fn(
        "get_protocol_hierarchy",
        "Get the protocol hierarchy statistics for the capture (or a filtered subset). "
        "Good first step for 'what is in this capture?'.",
        _object({"display_filter": _FILTER_PROP}),
    ),
    _fn(
        "get_expert_info",
        "Get Wireshark expert warnings/errors (retransmissions, malformed packets, resets, etc.). "
        "Optionally restricted by a display filter.",
        _object({"display_filter": _FILTER_PROP}),
    ),
    _fn(
        "get_conversations",
        "List conversations for one protocol with packet/byte counts. Good for finding top talkers. "
        "Only eth, ip, ipv6, tcp, and udp are supported.",
        _object(
            {
                "protocol": {"type": "string", "enum": list(GUI_PROTOCOLS)},
                "display_filter": _FILTER_PROP,
            },
            ["protocol"],
        ),
    ),
    _fn(
        "get_endpoints",
        "List endpoints for one protocol with packet/byte counts. "
        "Only eth, ip, ipv6, tcp, and udp are supported.",
        _object(
            {
                "protocol": {"type": "string", "enum": list(GUI_PROTOCOLS)},
                "display_filter": _FILTER_PROP,
            },
            ["protocol"],
        ),
    ),
    _fn(
        "follow_stream",
        "Follow a TCP/UDP/TLS/HTTP/HTTP2/QUIC stream and return its reassembled ASCII content. "
        "Find stream numbers with list_packets (tcp.stream or udp.stream) or get_conversations.",
        _object(
            {
                "protocol": {"type": "string", "enum": list(STREAM_PROTOCOLS)},
                "stream": {"type": "integer", "minimum": 0},
            },
            ["protocol", "stream"],
        ),
    ),
    _fn(
        "get_field_values",
        "Count the most common values of one field, optionally within a display filter. "
        "Useful for questions such as 'top destination IPs', 'which DNS names appear?', or "
        "'what TLS SNI values are present?'. Scans up to 5000 matching packets.",
        _object(
            {
                "field": {
                    "type": "string",
                    "description": "One Wireshark field, e.g. ip.dst, dns.qry.name, tls.handshake.extensions_server_name.",
                },
                "display_filter": _FILTER_PROP,
                "limit": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 100,
                    "description": "Number of distinct values to return. Defaults to 30.",
                },
            },
            ["field"],
        ),
    ),
    _fn(
        "get_statistic",
        "Run one of Wireshark's built-in statistics: DNS tree, HTTP tree, HTTP requests, or DHCP tree.",
        _object(
            {
                "kind": {"type": "string", "enum": list(STATISTIC_KINDS)},
                "display_filter": _FILTER_PROP,
            },
            ["kind"],
        ),
    ),
    _fn(
        "get_io_stat",
        "Get the I/O statistics table (packets/bytes per time interval).",
        _object(
            {
                "interval": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 300,
                    "description": "Interval in seconds.",
                },
                "display_filter": _FILTER_PROP,
            },
            ["interval"],
        ),
    ),
]

TOOL_SCHEMAS = GUI_TOOL_SCHEMAS + LOCAL_TOOL_SCHEMAS
GUI_TOOL_NAMES = {schema["function"]["name"] for schema in GUI_TOOL_SCHEMAS}
LOCAL_TOOL_NAMES = {schema["function"]["name"] for schema in LOCAL_TOOL_SCHEMAS}


# --------------------------------------------------------------------- arguments
def _str_arg(
    args: dict[str, Any],
    key: str,
    *,
    required: bool = False,
    max_length: int = MAX_FILTER_CHARS,
    strip: bool = True,
) -> Optional[str]:
    if key not in args or args[key] is None:
        if required:
            raise ToolError(f"Missing required argument: {key}")
        return None
    value = args[key]
    if not isinstance(value, str):
        raise ToolError(f"Argument '{key}' must be a string.")
    if strip:
        value = value.strip()
    if required and not value:
        raise ToolError(f"Argument '{key}' must not be empty.")
    if len(value) > max_length:
        raise ToolError(f"Argument '{key}' is too long (maximum {max_length} characters).")
    return value


def _single_line(value: str) -> str:
    if "\n" in value or "\r" in value:
        raise ToolError("A display filter must be a single line.")
    return value


def _filter_arg(args: dict[str, Any], key: str = "display_filter") -> Optional[str]:
    value = _str_arg(args, key, required=False)
    if value:
        _single_line(value)
    return value or None


def _filter_value(args: dict[str, Any], key: str = "filter") -> str:
    value = _str_arg(args, key, required=True) or ""
    if not value:
        raise ToolError(f"Argument '{key}' must not be empty.")
    return _single_line(value)


def _int_arg(
    args: dict[str, Any],
    key: str,
    *,
    minimum: int,
    maximum: int,
    required: bool = False,
    default: Optional[int] = None,
) -> int:
    if key not in args or args[key] is None:
        if required:
            raise ToolError(f"Missing required argument: {key}")
        if default is None:
            raise ToolError(f"Missing required argument: {key}")
        return default
    value = args[key]
    if isinstance(value, bool):
        raise ToolError(f"Argument '{key}' must be an integer.")
    try:
        number = int(value)
    except (TypeError, ValueError):
        raise ToolError(f"Argument '{key}' must be an integer.") from None
    if number < minimum or number > maximum:
        raise ToolError(f"Argument '{key}' must be between {minimum} and {maximum}.")
    return number


def _bool_arg(args: dict[str, Any], key: str, default: bool = False) -> bool:
    if key not in args or args[key] is None:
        return default
    value = args[key]
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        return value.strip().lower() in {"1", "true", "yes", "on"}
    if isinstance(value, (int, float)):
        return bool(value)
    raise ToolError(f"Argument '{key}' must be a boolean.")


def _fields_arg(args: dict[str, Any]) -> Optional[list[str]]:
    if "fields" not in args or args["fields"] is None:
        return None
    raw = args["fields"]
    if not isinstance(raw, list) or not all(isinstance(item, str) for item in raw):
        raise ToolError("Argument 'fields' must be an array of field names.")
    fields = [item.strip() for item in raw if item.strip()]
    if not fields:
        return None
    if len(fields) > 12:
        raise ToolError("At most 12 fields may be requested.")
    for field in fields:
        if not FIELD_RE.match(field):
            raise ToolError(f"Invalid field name: {field!r}")
    return fields


# ------------------------------------------------------------------------ GUI
def normalize_gui_action(name: str, args: dict[str, Any]) -> dict[str, Any]:
    """Validate a model-provided GUI tool call and map it to a Lua action."""
    if name == "apply_display_filter":
        return {"action": "apply_filter", "filter": _filter_value(args)}
    if name == "clear_display_filter":
        return {"action": "clear_filter"}
    if name == "isolate_packet":
        return {
            "action": "isolate_frame",
            "frame": _int_arg(args, "frame_number", minimum=1, maximum=10**9, required=True),
        }
    if name == "colorize_packets":
        return {
            "action": "colorize",
            "filter": _filter_value(args),
            "color_slot": _int_arg(args, "color_slot", minimum=1, maximum=10, required=True),
        }
    if name == "clear_color_slot":
        return {
            "action": "clear_color",
            "color_slot": _int_arg(args, "color_slot", minimum=1, maximum=10, required=True),
        }
    if name == "clear_all_color_slots":
        return {"action": "clear_all_colors"}
    if name == "reload_capture":
        return {"action": "reload_packets"}
    if name == "redissect_capture":
        return {"action": "redissect_packets"}
    if name == "copy_to_clipboard":
        return {
            "action": "copy_to_clipboard",
            "text": _str_arg(args, "text", required=True, max_length=50000, strip=False) or "",
        }
    raise ToolError(f"Unknown GUI tool: {name}")


def validate_action_filter(action: dict[str, Any], runner: Optional[TsharkRunner]) -> None:
    """Validate filters in a GUI action before asking Lua to apply them."""
    value = ""
    if action.get("action") in {"apply_filter", "colorize"}:
        value = str(action.get("filter") or "").strip()
    elif action.get("action") == "isolate_frame":
        value = f"frame.number == {int(action.get('frame') or 0)}"
    if not value:
        return
    if "\n" in value or "\r" in value:
        raise ToolError("A display filter must be a single line.")
    if len(value) > MAX_FILTER_CHARS:
        raise ToolError("Display filter is too long.")
    if runner is not None and runner.capture is not None:
        valid, error = runner.validate_filter(value)
        if not valid:
            raise ToolError(f"Invalid display filter: {error}")


# --------------------------------------------------------------------- analysis
def execute_local_tool(runner: Optional[TsharkRunner], name: str, args: dict[str, Any]) -> dict[str, Any]:
    if runner is None:
        raise ToolError(
            "TShark is not available, so packet analysis cannot run. "
            "Set wireshark.tshark_path in config.json or install Wireshark with TShark."
        )

    try:
        if name == "get_capture_info":
            return runner.capture_info()

        if name == "list_packets":
            return runner.list_packets(
                _filter_arg(args),
                _fields_arg(args),
                _int_arg(args, "limit", minimum=1, maximum=100, default=30),
            )

        if name == "get_packet_details":
            return runner.packet_details(
                _int_arg(args, "frame_number", minimum=1, maximum=10**9, required=True),
                include_bytes=_bool_arg(args, "include_bytes", False),
            )

        if name == "get_protocol_hierarchy":
            return runner.protocol_hierarchy(_filter_arg(args))

        if name == "get_expert_info":
            return runner.expert_info(_filter_arg(args))

        if name == "get_conversations":
            protocol = _str_arg(args, "protocol", required=True) or ""
            if protocol not in PROTOCOLS:
                raise ToolError(f"Unsupported protocol: {protocol}")
            return runner.conversations(protocol, _filter_arg(args))

        if name == "get_endpoints":
            protocol = _str_arg(args, "protocol", required=True) or ""
            if protocol not in PROTOCOLS:
                raise ToolError(f"Unsupported protocol: {protocol}")
            return runner.endpoints(protocol, _filter_arg(args))

        if name == "follow_stream":
            protocol = _str_arg(args, "protocol", required=True) or ""
            if protocol not in FOLLOW_PROTOCOLS:
                raise ToolError(f"Unsupported follow protocol: {protocol}")
            return runner.follow_stream(
                protocol,
                _int_arg(args, "stream", minimum=0, maximum=10**9, required=True),
            )

        if name == "get_field_values":
            field = _str_arg(args, "field", required=True, max_length=200) or ""
            if not FIELD_RE.match(field):
                raise ToolError(f"Invalid field name: {field!r}")
            return runner.field_values(
                field,
                _filter_arg(args),
                _int_arg(args, "limit", minimum=1, maximum=100, default=30),
            )

        if name == "get_statistic":
            kind = _str_arg(args, "kind", required=True) or ""
            if kind not in STATISTIC_KINDS:
                raise ToolError(f"Unsupported statistic: {kind}")
            return runner.statistic(kind, _filter_arg(args))

        if name == "get_io_stat":
            return runner.io_stat(
                _int_arg(args, "interval", minimum=1, maximum=300, required=True),
                _filter_arg(args),
            )
    except _TsharkToolError as exc:
        raise ToolError(str(exc)) from exc

    raise ToolError(f"Unknown analysis tool: {name}")
