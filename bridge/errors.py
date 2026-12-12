"""Shared error types for the bridge."""

from __future__ import annotations


class BridgeError(RuntimeError):
    """Base class for expected, user-facing bridge failures."""


class ToolError(BridgeError):
    """A tool call failed in a way the model can see and react to."""


class AgentError(BridgeError):
    """The agent loop could not continue."""
