"""Decide whether one action is inside an approved scope."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta
from urllib.parse import urlsplit

from security_verification.policy.models import (
    HUMAN_APPROVAL,
    LAB_ENVIRONMENTS,
    LOW_IMPACT_ACTIVE,
    PERMITTED_ACTIONS,
    READ_ONLY,
    UNAVAILABLE_ACTIONS,
    ScopeDocument,
)


@dataclass(frozen=True)
class ApprovalView:
    id: str
    descriptor: str
    expires_at: datetime
    status: str


@dataclass(frozen=True)
class Decision:
    allowed: bool
    reason: str
    scope_id: str | None = None
    approval_id: str | None = None
    pending_name: str | None = None
    pending_parent: str | None = None


def action_descriptor(action: str, target: str, account: str) -> str:
    return f"{action}|{normalize_name(target)}|{account}"


def normalize_name(value: str) -> str:
    text = value.strip().lower()
    if "://" in text:
        parts = urlsplit(text)
        host = parts.hostname or ""
        port = f":{parts.port}" if parts.port else ""
        path = parts.path.rstrip("/")
        return f"{host}{port}{path}"
    return text.rstrip("/")


def _split_host_path(name: str) -> tuple[str, str]:
    host, sep, path = name.partition("/")
    if not sep:
        return host, ""
    return host, path


def is_narrower(target: str, entry: str) -> bool:
    """True when target sits under entry and is not the entry itself."""
    if target == entry or not target or not entry:
        return False
    target_host, target_path = _split_host_path(target)
    entry_host, entry_path = _split_host_path(entry)
    if target_host == entry_host:
        if entry_path == "":
            return target_path != ""
        return target_path.startswith(entry_path + "/")
    if target_path == "" and entry_path == "" and target_host.endswith("." + entry_host):
        return True
    return False


def matching_parent(target: str, entries: list[str]) -> str | None:
    parents = [entry for entry in entries if is_narrower(target, entry)]
    if not parents:
        return None
    return max(parents, key=len)


def authorize(
    target: str,
    action: str,
    account: str,
    when: datetime,
    *,
    scope_id: str | None,
    scope: ScopeDocument | None,
    approvals: list[ApprovalView],
    confirmed_names: set[str],
    recent_active_allows: int,
    local: bool = False,
) -> Decision:
    """Return allowed or refused for one target, action, account, and time."""
    if action in UNAVAILABLE_ACTIONS or action not in PERMITTED_ACTIONS:
        return Decision(False, "action is not available")

    if scope is None or scope_id is None:
        return Decision(False, "no active approved scope")

    if when < scope.starts_at or when > scope.ends_at:
        return Decision(False, "outside the authorization window", scope_id=scope_id)

    if local and action == LOW_IMPACT_ACTIVE:
        return Decision(False, "local analysis cannot contact a target", scope_id=scope_id)

    normalized = normalize_name(target)
    allowlist = [normalize_name(item) for item in scope.allowlist]
    exclusions = [normalize_name(item) for item in scope.exclusions]
    if not local and (normalized in exclusions or matching_parent(normalized, exclusions) is not None):
        return Decision(False, "target is excluded", scope_id=scope_id)

    exact = normalized in allowlist
    parent = matching_parent(normalized, allowlist)
    confirmed = normalized in confirmed_names and parent is not None
    if not local and not exact and not confirmed:
        return Decision(
            False,
            "target is not on the allowlist",
            scope_id=scope_id,
            pending_name=normalized,
            pending_parent=parent,
        )

    if action != READ_ONLY and scope.environment_kind == "production":
        return Decision(False, "production scopes allow read-only actions only", scope_id=scope_id)

    if action in (LOW_IMPACT_ACTIVE, HUMAN_APPROVAL) and scope.environment_kind not in LAB_ENVIRONMENTS:
        return Decision(False, "active checks require an isolated lab or approved sandbox", scope_id=scope_id)

    if action not in scope.permitted_action_classes:
        return Decision(False, "action is not permitted by the scope", scope_id=scope_id)

    if account and account not in {ref.name for ref in scope.credential_refs}:
        return Decision(False, "account is not a named test credential", scope_id=scope_id)

    if action in (LOW_IMPACT_ACTIVE, HUMAN_APPROVAL):
        if recent_active_allows >= scope.rate_limit.max_actions:
            return Decision(False, "rate limit exceeded", scope_id=scope_id)

    if action == HUMAN_APPROVAL:
        descriptor = action_descriptor(action, target, account)
        match = next(
            (
                item
                for item in approvals
                if item.descriptor == descriptor
                and item.status == "approved"
                and item.expires_at > when
            ),
            None,
        )
        if match is None:
            expired = any(
                item.descriptor == descriptor and item.status == "approved" and item.expires_at <= when
                for item in approvals
            )
            if expired:
                return Decision(False, "approval has expired", scope_id=scope_id)
            return Decision(False, "human approval is required for this action", scope_id=scope_id)
        return Decision(True, "allowed", scope_id=scope_id, approval_id=match.id)

    return Decision(True, "allowed", scope_id=scope_id)


def window_start(when: datetime, seconds: int) -> datetime:
    return when - timedelta(seconds=seconds)
