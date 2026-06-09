"""Publish audit events from this app to HighPo's POST /api/interaction sink.

The MCP Security Gateway records every action in an in-memory deque
(AuditLogger). This module ALSO posts each event to a remote HighPo instance
so the same audit entries show up in HighPo's centralized review queue where
a human can grade each one (✓ met / ✗ not met / ⚠ partial).

Best-effort by design: if HighPo is unreachable or returns an error, we log a
warning and let the security-sim keep working. The local audit deque is the
authoritative log; HighPo is an opt-in sink for cross-app review.

Config (env vars, all optional):
  HIGHPO_URL                base URL (default http://127.0.0.1:8765)
  HIGHPO_PUBLISHER_ENABLED  "1" to publish (default), "0" to disable entirely
  HIGHPO_TIMEOUT_S          request timeout in seconds (default 2.0)
"""
from __future__ import annotations

import logging
import os
from typing import Optional, Tuple

import requests

logger = logging.getLogger(__name__)

# Configuration is read once at import time. The webapp restarts on code
# changes anyway, so this matches the rest of the app's env-driven config.
HIGHPO_URL = os.environ.get("HIGHPO_URL", "http://127.0.0.1:8765").rstrip("/")
HIGHPO_TIMEOUT_S = float(os.environ.get("HIGHPO_TIMEOUT_S", "2.0"))
ENABLED = os.environ.get("HIGHPO_PUBLISHER_ENABLED", "1") == "1"

# Substrings that mark an outcome as an error / a policy block. The audit log
# uses free-text outcomes like "success", "forbidden", "not found", etc., so
# we classify heuristically.
_ERROR_HINTS = (
    "error", "fail", "forbidden", "denied", "not_found", "missing",
    "invalid", "rejected", "unauthorized",
)
_BLOCK_HINTS = ("forbidden", "denied", "blocked", "rejected", "unauthorized")


def _classify_outcome(outcome: str) -> Tuple[bool, bool, Optional[str]]:
    """Free-text outcome → (is_error, blocked, block_reason).

    Block events are a subset of errors — anything that was actively rejected
    by an access-control check rather than a benign 'no such file' miss.
    """
    lower = (outcome or "").lower()
    is_error = any(h in lower for h in _ERROR_HINTS)
    blocked = any(h in lower for h in _BLOCK_HINTS)
    block_reason = outcome if blocked else None
    return is_error, blocked, block_reason


def publish(
    *,
    username: str,
    authenticated: bool,
    action: str,
    resource: str,
    outcome: str,
    timestamp: str,
) -> None:
    """Post one audit entry to HighPo's ingest endpoint. Best-effort, never raises.

    Maps the security-sim's audit fields to HighPo's interactions schema:
      action    → tool_name
      timestamp → ts_request / ts_response   (the action is treated as instant)
      username  → agent_id ("mcp-security-sim/<username>", so the UI groups
                  events by user while still namespacing to this source)
      resource  → args.resource              (the file path acted on)
      outcome   → response.outcome           (free-text result)
      derived   → is_error, blocked, block_reason from _classify_outcome
    """
    if not ENABLED:
        return

    is_error, blocked, block_reason = _classify_outcome(outcome)
    payload = {
        "tool_name": action,
        "ts_request": timestamp,
        "ts_response": timestamp,
        "agent_id": f"mcp-security-sim/{username}",
        "args": {
            "resource": resource,
            "username": username,
            "authenticated": authenticated,
        },
        "response": {"outcome": outcome},
        "is_error": is_error,
        "blocked": blocked,
        "block_reason": block_reason,
    }

    try:
        resp = requests.post(
            f"{HIGHPO_URL}/api/interaction",
            json=payload,
            timeout=HIGHPO_TIMEOUT_S,
        )
        if not resp.ok:
            # Don't spam stderr with the full response — first 200 chars is enough.
            logger.warning(
                "HighPo publish returned %s: %s",
                resp.status_code, resp.text[:200],
            )
    except requests.RequestException as exc:
        # Most common cause: HighPo isn't running. That's fine — the audit deque
        # is authoritative locally; HighPo is just an opt-in sink.
        logger.warning("HighPo publish failed (%s=%s): %r", "url", HIGHPO_URL, exc)
