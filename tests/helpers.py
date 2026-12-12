from __future__ import annotations

import json
import os
import socket
import struct
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any, Optional


def write_pcap(path: Path) -> Path:
    """Write a one-packet Ethernet/IPv4/UDP capture (10.0.0.1 -> 10.0.0.2)."""

    payload = b"wireshark-ai-test"
    udp = struct.pack("!HHHH", 12345, 9999, 8 + len(payload), 0) + payload
    ip_total = 20 + len(udp)
    ip = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        ip_total,
        0x1234,
        0,
        64,
        17,
        0,
        socket.inet_aton("10.0.0.1"),
        socket.inet_aton("10.0.0.2"),
    )
    eth = bytes.fromhex("001122334455") + bytes.fromhex("66778899aabb") + b"\x08\x00"
    frame = eth + ip + udp

    global_header = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    packet_header = struct.pack("<IIII", 1_700_000_000, 0, len(frame), len(frame))
    path.write_bytes(global_header + packet_header + frame)
    return path


def make_config(
    path: Path,
    base_url: str,
    model: str = "test-model",
    extra: Optional[dict[str, Any]] = None,
) -> Path:
    data: dict[str, Any] = {
        "base_url": base_url,
        "model": model,
        "timeout_seconds": 10,
        "max_rounds": 6,
        "max_calls_per_round": 8,
        "privacy": {
            "redact_secrets": True,
            "allow_packet_bytes": False,
            "max_tool_output_chars": 12000,
        },
    }
    if extra:
        data.update(extra)
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    return path


class FakeProvider:
    """A tiny OpenAI-compatible HTTP server for tests."""

    def __init__(self) -> None:
        self.requests: list[dict[str, Any]] = []
        self.responses: list[tuple[int, dict[str, Any] | str]] = []
        self.headers: list[dict[str, str]] = []
        self._lock = threading.Lock()
        provider = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(length)
                try:
                    body = json.loads(raw.decode("utf-8"))
                except ValueError:
                    body = {}
                with provider._lock:
                    provider.requests.append(body)
                    provider.headers.append({k: v for k, v in self.headers.items()})
                    if provider.responses:
                        status, payload = provider.responses.pop(0)
                    else:
                        status, payload = 500, {"error": {"message": "no scripted response"}}
                data = (
                    json.dumps(payload, ensure_ascii=False).encode("utf-8")
                    if not isinstance(payload, str)
                    else payload.encode("utf-8")
                )
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def log_message(self, *_args: Any) -> None:
                return

        self.server = HTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    @property
    def base_url(self) -> str:
        host, port = self.server.server_address
        return f"http://{host}:{port}/v1"

    def __enter__(self) -> "FakeProvider":
        self.thread.start()
        return self

    def __exit__(self, *_exc: Any) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)

    def queue(self, payload: dict[str, Any] | str, status: int = 200) -> None:
        self.responses.append((status, payload))

    def queue_message(
        self,
        content: str = "",
        tool_calls: Optional[list[dict[str, Any]]] = None,
        finish_reason: str = "stop",
    ) -> None:
        message: dict[str, Any] = {"role": "assistant", "content": content}
        if tool_calls:
            message["tool_calls"] = tool_calls
        self.queue(
            {
                "id": "chatcmpl-test",
                "object": "chat.completion",
                "choices": [{"index": 0, "message": message, "finish_reason": finish_reason}],
                "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2},
            }
        )


def tool_call(call_id: str, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": call_id,
        "type": "function",
        "function": {"name": name, "arguments": json.dumps(arguments)},
    }


def wait_for(predicate, timeout: float = 3.0) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if predicate():
            return True
        time.sleep(0.01)
    return False


def clean_env_key() -> None:
    os.environ.pop("WIRESHARK_AI_API_KEY", None)
