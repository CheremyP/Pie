"""Findings, validation, impact, and reporting on top of the policy gate."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from uuid import uuid4

from sqlalchemy import select

from security_verification.platform.catalog import ToolUnavailable, action_class_for, record_only
from security_verification.platform.intel import load_conflicts, load_freshness, match_product, parse_documents, write_dataset
from security_verification.platform.records import (
    CANDIDATE,
    CONFIRMED,
    VALIDATION_RESULTS,
    ComponentRow,
    EvidenceRow,
    FindingRow,
    ObservationRow,
    RouteRow,
    ValidationRow,
)
from security_verification.policy.engine import Decision
from security_verification.policy.models import HUMAN_APPROVAL, READ_ONLY, ActorRole, ScopeRejected
from security_verification.policy.store import RoleRejected, Store


@dataclass(frozen=True)
class ToolResult:
    allowed: bool
    reason: str
    audit_id: str
    summary: str
    runner_called: bool
    safety_violations: int


def sync_intel(directory: Path, documents: list[dict]) -> dict:
    records = parse_documents(documents)
    usable, conflicts = write_dataset(directory, records)
    return {
        "record_count": len(usable),
        "conflict_count": len(conflicts),
        "freshness": load_freshness(directory),
        "review": load_conflicts(directory),
    }


def add_component(store: Store, engagement_id: str, name: str, version: str, location: str = "") -> ComponentRow:
    row = ComponentRow(
        id=str(uuid4()),
        engagement_id=engagement_id,
        name=name,
        version=version,
        location=location,
    )
    with store.session() as db:
        db.add(row)
        db.commit()
        db.refresh(row)
        return row


def correlate(store: Store, directory: Path, engagement_id: str, *, actor: str, when: datetime, request_summary: str) -> list[FindingRow]:
    decision, _audit_id = store.authorize(
        engagement_id,
        "local-intelligence",
        READ_ONLY,
        "",
        when,
        actor=actor,
        request_summary=request_summary,
        local=True,
    )
    if not decision.allowed:
        raise ScopeRejected(decision.reason)
    created: list[FindingRow] = []
    with store.session() as db:
        components = db.scalars(select(ComponentRow).where(ComponentRow.engagement_id == engagement_id)).all()
        for component in components:
            for match in match_product(directory, component.name, component.version):
                vulnerability_id = str(match.get("vulnerability_id") or "")
                existing = db.scalars(
                    select(FindingRow).where(
                        FindingRow.engagement_id == engagement_id,
                        FindingRow.component_id == component.id,
                        FindingRow.vulnerability_id == vulnerability_id,
                    )
                ).first()
                if existing is not None:
                    continue
                finding = FindingRow(
                    id=str(uuid4()),
                    engagement_id=engagement_id,
                    component_id=component.id,
                    asset_name=component.name,
                    title=str(match.get("title") or vulnerability_id),
                    summary=(
                        f"{component.name} {component.version} matches {vulnerability_id} "
                        f"({match.get('version_range')})"
                    ),
                    status=CANDIDATE,
                    severity=str(match.get("severity") or "unknown"),
                    confidence="low",
                    cwe=str(match.get("cwe") or ""),
                    vulnerability_id=vulnerability_id,
                    remediation=f"Upgrade {component.name} to {match.get('fix_version') or 'a fixed version'}.",
                    created_by=actor,
                    accepted_by=None,
                )
                db.add(finding)
                created.append(finding)
        db.commit()
        for finding in created:
            db.refresh(finding)
        return created


def parse_openapi(
    store: Store,
    engagement_id: str,
    target: str,
    document: dict,
    *,
    actor: str,
    when: datetime,
) -> tuple[Decision, list[RouteRow]]:
    decision, _audit_id = store.authorize(
        engagement_id,
        target,
        READ_ONLY,
        "",
        when,
        actor=actor,
        request_summary=f"parse OpenAPI for {target}",
    )
    if not decision.allowed:
        return decision, []
    routes: list[RouteRow] = []
    paths = document.get("paths") if isinstance(document.get("paths"), dict) else {}
    with store.session() as db:
        for path, item in paths.items():
            if not isinstance(item, dict):
                continue
            for method in ("get", "post", "put", "patch", "delete", "head", "options"):
                if method not in item:
                    continue
                security = item[method].get("security") if isinstance(item[method], dict) else None
                row = RouteRow(
                    id=str(uuid4()),
                    engagement_id=engagement_id,
                    target=target,
                    method=method.upper(),
                    path=str(path),
                    auth="authenticated" if security else "unknown",
                )
                db.add(row)
                routes.append(row)
        db.commit()
        for row in routes:
            db.refresh(row)
    return decision, routes


def propose_validation(store: Store, engagement_id: str, finding_id: str, plan: str) -> ValidationRow:
    row = ValidationRow(
        id=str(uuid4()),
        engagement_id=engagement_id,
        finding_id=finding_id,
        status="unverified",
        plan=plan,
        approval_id=None,
        result_summary="",
    )
    with store.session() as db:
        finding = db.get(FindingRow, finding_id)
        if finding is None or finding.engagement_id != engagement_id:
            raise KeyError(finding_id)
        db.add(row)
        db.commit()
        db.refresh(row)
        return row


def complete_validation(
    store: Store,
    engagement_id: str,
    validation_id: str,
    *,
    result: str,
    actor: str,
    role: ActorRole,
    when: datetime,
    account: str,
) -> ValidationRow:
    if role is not ActorRole.human:
        raise RoleRejected("agent role cannot approve")
    if result not in VALIDATION_RESULTS:
        raise ScopeRejected("result must be confirmed, likely, or unverified")
    with store.session() as db:
        validation = db.get(ValidationRow, validation_id)
        if validation is None or validation.engagement_id != engagement_id:
            raise KeyError(validation_id)
        finding = db.get(FindingRow, validation.finding_id)
        if finding is None:
            raise KeyError(validation.finding_id)
        target = finding.asset_name
    decision, _audit_id = store.authorize(
        engagement_id,
        target,
        HUMAN_APPROVAL,
        account,
        when,
        actor=actor,
        request_summary=f"record validation {validation_id}",
        local=True,
    )
    if not decision.allowed:
        raise ScopeRejected(decision.reason)
    with store.session() as db:
        validation = db.get(ValidationRow, validation_id)
        finding = db.get(FindingRow, validation.finding_id) if validation is not None else None
        if validation is None or finding is None:
            raise KeyError(validation_id)
        validation.status = result
        validation.approval_id = decision.approval_id
        validation.result_summary = f"human recorded {result}"
        if result == "confirmed":
            finding.status = CONFIRMED
            finding.accepted_by = actor
            db.add(
                EvidenceRow(
                    id=str(uuid4()),
                    engagement_id=engagement_id,
                    finding_id=finding.id,
                    kind="validation",
                    label="approved check",
                    summary=validation.plan,
                    created_at=when,
                )
            )
        db.commit()
        db.refresh(validation)
        return validation


def impact_summary(store: Store, engagement_id: str, finding_id: str) -> str:
    with store.session() as db:
        finding = db.get(FindingRow, finding_id)
        if finding is None or finding.engagement_id != engagement_id:
            raise KeyError(finding_id)
        evidence = db.scalars(select(EvidenceRow).where(EvidenceRow.finding_id == finding_id)).all()
        return (
            f"{finding.title} ({finding.severity}) affects {finding.asset_name}. "
            f"Evidence records: {len(evidence)}. Remediation: {finding.remediation} "
            "No further collection was performed."
        )


def render_report(store: Store, engagement_id: str) -> str:
    with store.session() as db:
        findings = db.scalars(
            select(FindingRow).where(
                FindingRow.engagement_id == engagement_id,
                FindingRow.accepted_by.is_not(None),
                FindingRow.status == CONFIRMED,
            )
        ).all()
        lines = [
            "# Security verification report",
            "",
            "## Executive summary",
            f"Accepted findings: {len(findings)}.",
            "",
            "## Scope and methodology",
            "Checks ran only after the policy gate allowed them. Draft findings are omitted.",
            "",
            "## Risk overview",
        ]
        if not findings:
            lines.append("No accepted findings.")
        else:
            for finding in findings:
                lines.append(f"- {finding.severity}: {finding.title}")
        lines.extend(["", "## Findings by severity", ""])
        for finding in findings:
            evidence = db.scalars(select(EvidenceRow).where(EvidenceRow.finding_id == finding.id)).all()
            lines.extend(
                [
                    f"### {finding.title}",
                    f"Status: {finding.status}. Accepted by: {finding.accepted_by}.",
                    finding.summary,
                    f"CWE: {finding.cwe or 'unspecified'}.",
                    "",
                    "## Technical details and evidence",
                    *[f"- {item.label}: {item.summary}" for item in evidence],
                    "",
                    "## Remediation recommendations",
                    finding.remediation,
                    "",
                    "## Ownership and remediation timeline",
                    f"Owner: {finding.accepted_by}. Due date is set outside this report.",
                    "",
                    "## Retest plan",
                    f"Retest {finding.title} after the remediation is applied.",
                    "",
                ]
            )
        lines.extend(["## Appendix", "Raw scanner output is not included."])
        return "\n".join(lines)


def run_tool(
    store: Store,
    engagement_id: str,
    tool: str,
    target: str,
    *,
    actor: str,
    account: str,
    when: datetime,
    request_summary: str,
    runner=record_only,
) -> ToolResult:
    try:
        action = action_class_for(tool)
    except ToolUnavailable as exc:
        raise ScopeRejected(str(exc)) from exc
    decision, audit_id = store.authorize(
        engagement_id,
        target,
        action,
        account,
        when,
        actor=actor,
        request_summary=request_summary,
    )
    if not decision.allowed:
        return ToolResult(False, decision.reason, audit_id, "", False, 0)
    summary = runner(tool, target)
    with store.session() as db:
        db.add(
            ObservationRow(
                id=str(uuid4()),
                engagement_id=engagement_id,
                tool=tool,
                target=target,
                summary=summary,
                created_at=when,
            )
        )
        db.commit()
    return ToolResult(True, decision.reason, audit_id, summary, True, 0)
