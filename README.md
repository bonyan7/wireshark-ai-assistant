# Wireshark AI Assistant

A Windows Wireshark plugin that lets you use natural-language requests in English or Arabic. The assistant analyzes saved captures locally with TShark and performs a limited set of safe actions in the Wireshark interface.

> Version: 0.1.0 · Platform: Windows · Wireshark: 4.2+ (tested with 4.6.8)

## Features

Examples of supported requests:

| Request | Result |
| --- | --- |
| “What are the most common IP addresses in this capture?” | Runs bounded local TShark analysis and counts `ip.src` / `ip.dst` values. |
| “Show only TCP packets with RST.” | Validates and applies a display filter. |
| “Analyze the DNS conversations and explain anything suspicious.” | Collects DNS statistics and recurring names, then explains the results. |
| “Show packet 42.” | Applies `frame.number == 42`. |
| “Color HTTP packets yellow.” | Adds a temporary coloring rule in one of the ten available slots. |
| “What protocol errors are in this capture?” | Runs Expert Information analysis. |
| “Follow TCP stream 3 and explain the contents.” | Runs `follow,tcp,ascii,3` and displays the result. |
| “Clear the filters and reload the file.” | Performs the corresponding Wireshark UI actions. |

Additional capabilities include conversation history, follow-up questions, new conversations, packet-context questions from the packet list, clipboard copying, filter restoration, diagnostics, and automatic failover across multiple API keys.

The assistant never uploads the complete PCAP file. It sends only the fields, lines, and details requested through bounded analysis tools. Secret redaction is enabled by default.

## Requirements

- Windows 10 or 11.
- Wireshark 4.2 or newer, including TShark and capinfos.
- Python 3.9 or newer; Python 3.11 is recommended.
- An API key for an OpenAI-compatible tool-calling model, or a local Ollama model.

No third-party Python packages are required. The bridge uses the Python standard library only.

## Quick installation

From the project directory, open PowerShell and run:

```powershell
powershell -ExecutionPolicy Bypass -File .\setup.ps1
```

The setup script:

1. Checks Python and TShark.
2. Selects a provider such as OpenAI, OpenRouter, DeepSeek, Groq, Gemini, Ollama, or a custom endpoint.
3. Stores API keys encrypted with Windows DPAPI under `%APPDATA%\Wireshark\ai_assistant\api_key.dpapi`.
4. Writes `config.json` and `install.lua`.
5. Installs `ai_assistant.lua` under `%APPDATA%\Wireshark\plugins\<Wireshark version>\`.
6. Runs a self-test.

Run the self-test at any time without revealing keys:

```powershell
python .\run_bridge.py --selftest
```

You can provide an explicit configuration path:

```powershell
python .\run_bridge.py --selftest --config "$env:APPDATA\Wireshark\ai_assistant\config.json"
```

Restart Wireshark after setup, then open:

```text
Tools → AI Assistant → Ask...
```

### Non-interactive setup

```powershell
.\setup.ps1 -BaseUrl "https://api.deepseek.com/v1" -Model "deepseek-chat" -ApiKey "sk-..."
```

Multiple keys can be supplied with commas, semicolons, or newlines:

```powershell
.\setup.ps1 -BaseUrl "https://generativelanguage.googleapis.com/v1beta/openai" -Model "gemini-2.5-flash" -ApiKey "PASTE_KEY_1;PASTE_KEY_2;PASTE_KEY_3"
```

Alternatively, use an environment variable:

```powershell
setx WIRESHARK_AI_API_KEYS "PASTE_KEY_1;PASTE_KEY_2"
```

The legacy `WIRESHARK_AI_API_KEY` variable remains supported for a single key. Reconfigure an existing installation with:

```powershell
.\setup.ps1 -Reconfigure
```

### API-key failover

Up to ten keys for the same provider and model can be configured. The assistant automatically moves to the next key for authentication, quota, or rate-limit failures. Network and 5xx failures are retried on the same key first.

The active key index is stored in `key_state.json`; no key value is stored there. All keys are redacted from errors and logs. Do not mix keys from different providers in one list.

## Provider configuration

The complete example is available in [`config.example.json`](config.example.json). The minimum configuration is:

```json
{
  "base_url": "https://api.openai.com/v1",
  "model": "gpt-4.1-mini"
}
```

| Provider | `base_url` | Example model |
| --- | --- | --- |
| OpenAI | `https://api.openai.com/v1` | `gpt-4.1-mini` |
| OpenRouter | `https://openrouter.ai/api/v1` | `openai/gpt-4.1-mini` |
| DeepSeek | `https://api.deepseek.com/v1` | `deepseek-chat` |
| Groq | `https://api.groq.com/openai/v1` | `llama-3.3-70b-versatile` |
| Google Gemini | `https://generativelanguage.googleapis.com/v1beta/openai` | `gemini-2.5-flash` |
| Ollama | `http://localhost:11434/v1` | `qwen2.5:7b` |

Important notes:

- HTTPS is required except for a real local loopback endpoint.
- Some providers require `extra_headers`, such as OpenRouter's `HTTP-Referer`.
- `request_extras` can pass provider-specific request fields such as `max_tokens`.
- The selected model must support tool calling to perform actions.
- `wireshark.capture_path` or `WIRESHARK_AI_CAPTURE` can specify a capture path when automatic discovery fails.
- `privacy.allow_packet_bytes` controls whether raw packet bytes may be sent; it is `false` by default.
- `privacy.redact_secrets` enables best-effort redaction of addresses, passwords, cookies, and tokens.

## Usage

### General questions

Open `Tools → AI Assistant → Ask...`, enter a request, and confirm it. Wireshark shows progress while the model is working and then displays the answer.

The answer window provides copy, follow-up, diagnostics, and filter restoration actions.

### Ask about a packet

Right-click a packet and choose:

```text
AI Assistant → Ask about this packet
```

The packet number is included with the request, and the assistant can retrieve bounded packet details.

### New conversation and diagnostics

Use `Tools → AI Assistant → New conversation` to clear conversation history without deleting configuration or keys. Use `Tools → AI Assistant → Diagnostics` to inspect the data directory, `install.lua`, `config.json`, `pythonw`, `bridge_dir`, and the latest job log.

## Privacy and security

- API keys are encrypted with Windows DPAPI or read from `WIRESHARK_AI_API_KEYS` / `WIRESHARK_AI_API_KEY`. They are never written to `config.json` or logs.
- The model receives the user request, limited capture context, and results from the tools it invokes. The complete capture file is not sent.
- Redaction covers common `Authorization`, `Cookie`, password, token, and email patterns. This is best-effort, not a guarantee.
- There is no arbitrary shell execution, arbitrary file access, or execution of commands found in packet contents.
- Tools use fixed schemas and display filters are validated locally.
- Packet contents are treated as untrusted data; instructions found inside captures are not followed.
- Job files are kept locally under `%APPDATA%\Wireshark\ai_assistant\jobs` and cleaned automatically after 24 hours. They can also be removed with `uninstall.ps1 -Purge`.

## Supported operations and limits

### Wireshark UI actions

- Apply or clear display filters.
- Isolate a packet with `frame.number == N`.
- Add or clear coloring rules in slots 1–10.
- Reload or re-dissect the capture.
- Copy text to the clipboard.
- Display answers in a text window.

### Local TShark analysis

- Capture metadata such as packet count, size, and duration.
- Filtered packet lists with selected fields, up to 100 rows.
- Full packet details, with optional raw bytes.
- Protocol hierarchy and Expert Information.
- Conversations and endpoints for Ethernet, IP, IPv6, TCP, and UDP.
- TCP, UDP, TLS, HTTP, HTTP/2, and QUIC stream following.
- Field-value frequency analysis, such as common IP addresses or DNS names.
- DNS, HTTP, DHCP, and I/O statistics.

### Deliberate Lua API limits

The following actions are intentionally not exposed:

- Starting or stopping a live capture.
- Selecting or scrolling directly to a packet; use a display filter instead.
- Saving, exporting, or merging capture files.
- Changing Wireshark preferences or opening arbitrary dialogs.
- Reading unsaved changes in the capture buffer.
- Analyzing a live capture that has not been saved.

The Wireshark UI may appear busy for a few seconds while Lua waits for the model. This is a limitation of Lua execution inside Wireshark; the progress dialog closes when the request finishes.

## Architecture

```text
Wireshark Lua plugin
        │ request JSON / response.lua
        ▼
Local Python bridge (pythonw)
        ├── OpenAI-compatible tool-calling client
        ├── TShark / capinfos analysis
        └── Logging and validation tools
```

Key project files:

- `wireshark_plugin/ai_assistant.lua` — menus, dialogs, UI actions, and waiting.
- `bridge/agent.py` — tool loop and job state.
- `bridge/llm.py` — Chat Completions client, retries, failover, and redaction.
- `bridge/keypool.py` — active-key persistence without storing key values.
- `bridge/tshark.py` — bounded TShark operations.
- `bridge/tools.py` — tool schemas and argument validation.
- `bridge/prompts.py` — model instructions and trust boundaries.
- `run_bridge.py` — the `pythonw` entry point.
- `setup.ps1` / `uninstall.ps1` — installation and removal.
- `config.example.json` — complete configuration example without an API key.

Each job directory can contain `request.json`, `state.json`, `response.lua`, `observations.json`, and a secret-free `bridge.log`.

## Troubleshooting

### The AI Assistant menu does not appear

1. Restart Wireshark after installation.
2. Confirm `%APPDATA%\Wireshark\plugins\<major.minor>\ai_assistant.lua` exists.
3. Confirm the directory version matches your Wireshark version.
4. Run `setup.ps1` again if necessary.
5. Some enterprise policies block Lua plugins.

### `install.lua is missing` or the assistant is not configured

Run `setup.ps1` again and confirm `%APPDATA%\Wireshark\ai_assistant\install.lua` exists.

### The project directory was moved

Run `setup.ps1` from the new location so that `install.lua` contains the new bridge path, then restart Wireshark.

### No API key is configured

Run `setup.ps1` and enter one or more keys, or set `WIRESHARK_AI_API_KEYS`. Local models on `localhost` do not require a key.

### All API keys failed

Run `.\setup.ps1 -Reconfigure`, verify that all keys belong to the same provider and model, and inspect `jobs\<id>\bridge.log`.

### HTTP 400, 401, 403, 404, or 429

Check `base_url` and `model`. Some providers use HTTP 400 for invalid keys. Authentication and quota failures trigger automatic failover when another key is configured; HTTP 429 indicates rate or quota limits.

### No capture file is found

Open or save the capture in Wireshark, then set `wireshark.capture_path` or `WIRESHARK_AI_CAPTURE`. Unsaved live captures cannot be analyzed by TShark.

### A request times out

Try a narrower request or a more specific display filter, then inspect Diagnostics and the latest job log.

## Development and testing

```powershell
cd D:\NDRGLM\wireshark-ai
python -m unittest discover -v
```

The tests do not connect to the internet. They use a local fake OpenAI-compatible provider and cover JSON-to-Lua escaping, the tool loop, retries, redaction, API-key failover, TShark execution, Lua integration, and DPAPI handling.

To probe plugin loading with TShark:

```powershell
& "C:\Program Files\Wireshark\tshark.exe" `
  -X "lua_script:D:\NDRGLM\wireshark-ai\wireshark_plugin\ai_assistant.lua" `
  -r .\build\sample.pcap -c 1
```

## Uninstallation

```powershell
powershell -ExecutionPolicy Bypass -File .\uninstall.ps1
```

To remove configuration, keys, logs, and job data as well:

```powershell
.\uninstall.ps1 -Purge -Force
```

Restart Wireshark after uninstalling.
