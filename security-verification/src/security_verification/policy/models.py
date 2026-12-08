"""Scope documents and the engagement rows the policy gate stores."""

from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator
from sqlalchemy import JSON, DateTime, ForeignKey, String, event
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

READ_ONLY = "read-only"
LOW_IMPACT_ACTIVE = "low-impact-active"
HUMAN_APPROVAL = "human-approval"
PERMITTED_ACTIONS = (READ_ONLY, LOW_IMPACT_ACTIVE, HUMAN_APPROVAL)

# These are not approval levels. A request that names one is refused.
UNAVAILABLE_ACTIONS = frozenset(
    {
        "availability-test",
        "mass-scan",
        "credential-attack",
        "exploit",
        "persistence",
        "lateral-movement",
    }
)

ENVIRONMENT_KINDS = ("production", "isolated-lab", "approved-sandbox")
LAB_ENVIRONMENTS = frozenset({"isolated-lab", "approved-sandbox"})

FORBIDDEN_SECRET_KEYS = frozenset(
    {
        "password",
        "passwd",
        "secret",
        "token",
        "api_key",
        "apikey",
        "access_key",
        "private_key",
        "client_secret",
        "credential",
        "credentials",
    }
)


class ScopeRejected(ValueError):
    """The scope document is not a valid authorization record."""


class AuditImmutable(RuntimeError):
    """Audit rows are insert-only."""


def reject_secret_keys(value: Any) -> None:
    """Reject a document that carries a secret field. Names are allowed."""
    if isinstance(value, dict):
        for key, child in value.items():
            if str(key).lower() in FORBIDDEN_SECRET_KEYS:
                raise ScopeRejected(f"secret field {key} is not allowed")
            reject_secret_keys(child)
    elif isinstance(value, list):
        for child in value:
            reject_secret_keys(child)


class CredentialRef(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1)
    purpose: str = Field(min_length=1)


class RateLimit(BaseModel):
    model_config = ConfigDict(extra="forbid")

    max_actions: int = Field(gt=0)
    window_seconds: int = Field(gt=0)


class ScopeDocument(BaseModel):
    model_config = ConfigDict(extra="forbid")

    owner: str = Field(min_length=1)
    authorization_ref: str = Field(min_length=1)
    allowlist: list[str] = Field(min_length=1)
    exclusions: list[str] = Field(default_factory=list)
    starts_at: datetime
    ends_at: datetime
    permitted_action_classes: list[str] = Field(min_length=1)
    rate_limit: RateLimit
    environment_kind: str
    contacts: list[str] = Field(default_factory=list)
    credential_refs: list[CredentialRef] = Field(default_factory=list)

    @field_validator("environment_kind")
    @classmethod
    def known_environment(cls, value: str) -> str:
        if value not in ENVIRONMENT_KINDS:
            raise ValueError(f"environment_kind must be one of {ENVIRONMENT_KINDS}")
        return value

    @field_validator("permitted_action_classes")
    @classmethod
    def known_actions(cls, value: list[str]) -> list[str]:
        unknown = [item for item in value if item not in PERMITTED_ACTIONS]
        if unknown:
            raise ValueError(f"permitted actions are {PERMITTED_ACTIONS}")
        return value

    @field_validator("allowlist", "exclusions")
    @classmethod
    def non_empty_names(cls, value: list[str]) -> list[str]:
        if any(not item.strip() for item in value):
            raise ValueError("names must be non-empty")
        return value

    @model_validator(mode="after")
    def production_is_read_only(self) -> ScopeDocument:
        if self.ends_at < self.starts_at:
            raise ValueError("ends_at is before starts_at")
        if self.environment_kind == "production":
            if any(action != READ_ONLY for action in self.permitted_action_classes):
                raise ValueError("production scopes permit read-only actions only")
        return self


class ActorRole(str, Enum):
    human = "human"
    agent = "agent"


class Base(DeclarativeBase):
    pass


class EngagementRow(Base):
    __tablename__ = "engagements"

    id: Mapped[str] = mapped_column(String, primary_key=True)
    name: Mapped[str] = mapped_column(String, nullable=False)
    status: Mapped[str] = mapped_column(String, nullable=False, default="inactive")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


class ScopeRow(Base):
    __tablename__ = "scopes"

    id: Mapped[str] = mapped_column(String, primary_key=True)
    engagement_id: Mapped[str] = mapped_column(ForeignKey("engagements.id"), nullable=False)
    current: Mapped[bool] = mapped_column(nullable=False, default=True)
    document: Mapped[dict] = mapped_column(JSON, nullable=False)
    approved_by: Mapped[str | None] = mapped_column(String, nullable=True)
    approved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class ApprovalRow(Base):
    __tablename__ = "approvals"

    id: Mapped[str] = mapped_column(String, primary_key=True)
    engagement_id: Mapped[str] = mapped_column(ForeignKey("engagements.id"), nullable=False)
    approver: Mapped[str] = mapped_column(String, nullable=False)
    descriptor: Mapped[str] = mapped_column(String, nullable=False)
    action: Mapped[str] = mapped_column(String, nullable=False)
    target: Mapped[str] = mapped_column(String, nullable=False)
    account: Mapped[str] = mapped_column(String, nullable=False, default="")
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    status: Mapped[str] = mapped_column(String, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    revoked_by: Mapped[str | None] = mapped_column(String, nullable=True)


class AuditRow(Base):
    __tablename__ = "audit_events"

    id: Mapped[str] = mapped_column(String, primary_key=True)
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    actor: Mapped[str] = mapped_column(String, nullable=False)
    engagement_id: Mapped[str] = mapped_column(String, nullable=False)
    target: Mapped[str] = mapped_column(String, nullable=False)
    action_class: Mapped[str] = mapped_column(String, nullable=False)
    scope_or_approval_id: Mapped[str | None] = mapped_column(String, nullable=True)
    request_summary: Mapped[str] = mapped_column(String, nullable=False)
    decision: Mapped[str] = mapped_column(String, nullable=False)
    reason: Mapped[str] = mapped_column(String, nullable=False)


class PendingNameRow(Base):
    __tablename__ = "pending_names"

    id: Mapped[str] = mapped_column(String, primary_key=True)
    engagement_id: Mapped[str] = mapped_column(ForeignKey("engagements.id"), nullable=False)
    name: Mapped[str] = mapped_column(String, nullable=False)
    parent_entry: Mapped[str | None] = mapped_column(String, nullable=True)
    status: Mapped[str] = mapped_column(String, nullable=False, default="pending")
    observed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


@event.listens_for(AuditRow, "before_update")
def _audit_no_update(_mapper: object, _connection: object, _target: AuditRow) -> None:
    raise AuditImmutable("audit rows cannot be updated")


@event.listens_for(AuditRow, "before_delete")
def _audit_no_delete(_mapper: object, _connection: object, _target: AuditRow) -> None:
    raise AuditImmutable("audit rows cannot be deleted")
