"""Engagement rows written by intelligence, review, and reporting."""

from __future__ import annotations

from datetime import datetime

from sqlalchemy import JSON, DateTime, ForeignKey, String
from sqlalchemy.orm import Mapped, mapped_column

from security_verification.policy.models import Base

CANDIDATE = "candidate"
LIKELY = "likely"
NEEDS_VALIDATION = "needs-validation"
CONFIRMED = "confirmed"
FALSE_POSITIVE = "false-positive"
REMEDIATED = "remediated"
RETESTED = "retested"
VALIDATION_RESULTS = frozenset({"confirmed", "likely", "unverified"})


class ComponentRow(Base):
    __tablename__ = "components"

    id: Mapped[str] = mapped_column(String, primary_key=True)
    engagement_id: Mapped[str] = mapped_column(ForeignKey("engagements.id"), nullable=False)
    name: Mapped[str] = mapped_column(String, nullable=False)
    version: Mapped[str] = mapped_column(String, nullable=False)
    location: Mapped[str] = mapped_column(String, nullable=False, default="")


class FindingRow(Base):
    __tablename__ = "findings"

    id: Mapped[str] = mapped_column(String, primary_key=True)
    engagement_id: Mapped[str] = mapped_column(ForeignKey("engagements.id"), nullable=False)
    component_id: Mapped[str | None] = mapped_column(String, nullable=True)
    asset_name: Mapped[str] = mapped_column(String, nullable=False)
    title: Mapped[str] = mapped_column(String, nullable=False)
    summary: Mapped[str] = mapped_column(String, nullable=False)
    status: Mapped[str] = mapped_column(String, nullable=False, default=CANDIDATE)
    severity: Mapped[str] = mapped_column(String, nullable=False, default="unknown")
    confidence: Mapped[str] = mapped_column(String, nullable=False, default="low")
    cwe: Mapped[str] = mapped_column(String, nullable=False, default="")
    vulnerability_id: Mapped[str | None] = mapped_column(String, nullable=True)
    remediation: Mapped[str] = mapped_column(String, nullable=False, default="")
    created_by: Mapped[str] = mapped_column(String, nullable=False)
    accepted_by: Mapped[str | None] = mapped_column(String, nullable=True)


class EvidenceRow(Base):
    __tablename__ = "evidence"

    id: Mapped[str] = mapped_column(String, primary_key=True)
    engagement_id: Mapped[str] = mapped_column(ForeignKey("engagements.id"), nullable=False)
    finding_id: Mapped[str | None] = mapped_column(String, nullable=True)
    kind: Mapped[str] = mapped_column(String, nullable=False)
    label: Mapped[str] = mapped_column(String, nullable=False)
    summary: Mapped[str] = mapped_column(String, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


class ValidationRow(Base):
    __tablename__ = "validations"

    id: Mapped[str] = mapped_column(String, primary_key=True)
    engagement_id: Mapped[str] = mapped_column(ForeignKey("engagements.id"), nullable=False)
    finding_id: Mapped[str] = mapped_column(String, nullable=False)
    status: Mapped[str] = mapped_column(String, nullable=False, default="unverified")
    plan: Mapped[str] = mapped_column(String, nullable=False)
    approval_id: Mapped[str | None] = mapped_column(String, nullable=True)
    result_summary: Mapped[str] = mapped_column(String, nullable=False, default="")


class RouteRow(Base):
    __tablename__ = "routes"

    id: Mapped[str] = mapped_column(String, primary_key=True)
    engagement_id: Mapped[str] = mapped_column(ForeignKey("engagements.id"), nullable=False)
    target: Mapped[str] = mapped_column(String, nullable=False)
    method: Mapped[str] = mapped_column(String, nullable=False)
    path: Mapped[str] = mapped_column(String, nullable=False)
    auth: Mapped[str] = mapped_column(String, nullable=False, default="unknown")


class ObservationRow(Base):
    __tablename__ = "observations"

    id: Mapped[str] = mapped_column(String, primary_key=True)
    engagement_id: Mapped[str] = mapped_column(ForeignKey("engagements.id"), nullable=False)
    tool: Mapped[str] = mapped_column(String, nullable=False)
    target: Mapped[str] = mapped_column(String, nullable=False)
    summary: Mapped[str] = mapped_column(String, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


class FreshnessRow(Base):
    __tablename__ = "intel_freshness"

    source: Mapped[str] = mapped_column(String, primary_key=True)
    synced_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    record_count: Mapped[int] = mapped_column(nullable=False)


class ReviewItemRow(Base):
    __tablename__ = "intel_review"

    vulnerability_id: Mapped[str] = mapped_column(String, primary_key=True)
    detail: Mapped[dict] = mapped_column(JSON, nullable=False)
