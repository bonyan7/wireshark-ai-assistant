"""Wireshark AI Assistant - local, auditable bridge process.

The bridge is intentionally small and dependency-free (Python standard library
only).  It talks to an OpenAI-compatible chat-completions endpoint and returns
a restricted set of actions to the Wireshark Lua plugin.
"""

__version__ = "0.1.0"
