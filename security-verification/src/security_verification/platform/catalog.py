"""Named checks and the approval class each one is allowed to request.

External scanners are not launched. A check runs only after `authorize` allows
it, and the default runner records the request instead of starting a process.
"""

from __future__ import annotations

from collections.abc import Callable

from security_verification.policy.models import HUMAN_APPROVAL, LOW_IMPACT_ACTIVE, READ_ONLY, UNAVAILABLE_ACTIONS

TOOL_CLASSES: dict[str, str] = {
    "amass": READ_ONLY,
    "subfinder": READ_ONLY,
    "theharvester": READ_ONLY,
    "httpx": LOW_IMPACT_ACTIVE,
    "katana": LOW_IMPACT_ACTIVE,
    "ffuf": LOW_IMPACT_ACTIVE,
    "zap": LOW_IMPACT_ACTIVE,
    "mitmproxy": HUMAN_APPROVAL,
    "playwright": LOW_IMPACT_ACTIVE,
    "nuclei": LOW_IMPACT_ACTIVE,
    "semgrep": READ_ONLY,
    "codeql": READ_ONLY,
    "trivy": READ_ONLY,
    "grype": READ_ONLY,
    "syft": READ_ONLY,
    "osv-scanner": READ_ONLY,
    "openapi-parse": READ_ONLY,
    "correlate": READ_ONLY,
    "osquery": HUMAN_APPROVAL,
    "lynis": READ_ONLY,
    "velociraptor": HUMAN_APPROVAL,
    "report": READ_ONLY,
}

Runner = Callable[[str, str], str]


class ToolUnavailable(ValueError):
    """The named check is not offered."""


def action_class_for(tool: str) -> str:
    if tool not in TOOL_CLASSES:
        raise ToolUnavailable(f"{tool} is not an available check")
    action = TOOL_CLASSES[tool]
    if action in UNAVAILABLE_ACTIONS:
        raise ToolUnavailable(f"{tool} is not an available check")
    return action


def record_only(tool: str, target: str) -> str:
    """Record a gated request. This service does not start an external scanner."""
    return f"recorded {tool} against {target}; no external process started"
