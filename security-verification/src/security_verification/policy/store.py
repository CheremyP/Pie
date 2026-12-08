"""PostgreSQL-backed engagement store. Tests pass a SQLite URL."""

from __future__ import annotations

from datetime import datetime, timezone
from uuid import uuid4

from pydantic import ValidationError
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from security_verification.policy.engine import (
    ApprovalView,
    Decision,
    action_descriptor,
    authorize,
    matching_parent,
    normalize_name,
    window_start,
)
import security_verification.platform.records  # noqa: F401  (registers tables)
from security_verification.policy.models import (
    HUMAN_APPROVAL,
    LOW_IMPACT_ACTIVE,
    ActorRole,
    ApprovalRow,
    AuditRow,
    Base,
    EngagementRow,
    PendingNameRow,
    ScopeDocument,
    ScopeRejected,
    ScopeRow,
    reject_secret_keys,
)


def _engine(database_url: str):
    if database_url.startswith("sqlite"):
        return create_engine(
            database_url,
            connect_args={"check_same_thread": False},
            poolclass=StaticPool,
        )
    return create_engine(database_url)


class RoleRejected(PermissionError):
    """An agent actor called a human-only operation."""


class Store:
    def __init__(self, database_url: str) -> None:
        self.engine = _engine(database_url)
        Base.metadata.create_all(self.engine)
        self._sessions = sessionmaker(self.engine, expire_on_commit=False)

    def session(self) -> Session:
        return self._sessions()

    def create_engagement(self, name: str, *, when: datetime | None = None) -> EngagementRow:
        row = EngagementRow(
            id=str(uuid4()),
            name=name,
            status="inactive",
            created_at=when or datetime.now(timezone.utc),
        )
        with self.session() as db:
            db.add(row)
            db.commit()
            db.refresh(row)
            return row

    def submit_scope(self, engagement_id: str, document: dict, *, actor: str) -> ScopeRow:
        self._require_engagement(engagement_id)
        try:
            reject_secret_keys(document)
            parsed = ScopeDocument.model_validate(document)
        except (ScopeRejected, ValidationError) as exc:
            raise ScopeRejected(str(exc)) from exc
        row = ScopeRow(
            id=str(uuid4()),
            engagement_id=engagement_id,
            current=True,
            document=parsed.model_dump(mode="json"),
            approved_by=None,
            approved_at=None,
        )
        with self.session() as db:
            current = db.scalars(
                select(ScopeRow).where(ScopeRow.engagement_id == engagement_id, ScopeRow.current.is_(True))
            ).all()
            for previous in current:
                previous.current = False
            engagement = db.get(EngagementRow, engagement_id)
            if engagement is None:
                raise KeyError(engagement_id)
            engagement.status = "inactive"
            db.add(row)
            db.commit()
            db.refresh(row)
            return row

    def approve_scope(self, engagement_id: str, *, actor: str, role: ActorRole, when: datetime) -> ScopeRow:
        self._require_human(role)
        with self.session() as db:
            scope = self._current_scope(db, engagement_id)
            if scope is None:
                raise KeyError("scope")
            scope.approved_by = actor
            scope.approved_at = when
            engagement = db.get(EngagementRow, engagement_id)
            if engagement is None:
                raise KeyError(engagement_id)
            engagement.status = "active"
            db.commit()
            db.refresh(scope)
            return scope

    def approve_action(
        self,
        engagement_id: str,
        *,
        target: str,
        action: str,
        account: str,
        expires_at: datetime,
        actor: str,
        role: ActorRole,
        when: datetime,
    ) -> ApprovalRow:
        self._require_human(role)
        if action != HUMAN_APPROVAL:
            raise ScopeRejected("only human-approval actions can be approved")
        row = ApprovalRow(
            id=str(uuid4()),
            engagement_id=engagement_id,
            approver=actor,
            descriptor=action_descriptor(action, target, account),
            action=action,
            target=target,
            account=account,
            expires_at=expires_at,
            status="approved",
            created_at=when,
        )
        with self.session() as db:
            if db.get(EngagementRow, engagement_id) is None:
                raise KeyError(engagement_id)
            db.add(row)
            db.commit()
            db.refresh(row)
            return row

    def revoke_action(self, engagement_id: str, approval_id: str, *, actor: str, role: ActorRole) -> ApprovalRow:
        self._require_human(role)
        with self.session() as db:
            row = db.get(ApprovalRow, approval_id)
            if row is None or row.engagement_id != engagement_id:
                raise KeyError(approval_id)
            row.status = "revoked"
            row.revoked_by = actor
            db.commit()
            db.refresh(row)
            return row

    def confirm_pending(self, engagement_id: str, pending_id: str, *, actor: str, role: ActorRole) -> PendingNameRow:
        self._require_human(role)
        del actor
        with self.session() as db:
            row = db.get(PendingNameRow, pending_id)
            if row is None or row.engagement_id != engagement_id:
                raise KeyError(pending_id)
            scope = self._current_approved(db, engagement_id)
            if scope is None:
                raise ScopeRejected("no active approved scope")
            document = ScopeDocument.model_validate(scope.document)
            allowlist = [normalize_name(item) for item in document.allowlist]
            if matching_parent(row.name, allowlist) is None:
                raise ScopeRejected("only a narrower name under the allowlist can be confirmed")
            row.status = "confirmed"
            db.commit()
            db.refresh(row)
            return row

    def authorize(
        self,
        engagement_id: str,
        target: str,
        action: str,
        account: str,
        when: datetime,
        *,
        actor: str,
        request_summary: str,
        local: bool = False,
    ) -> tuple[Decision, str]:
        with self.session() as db:
            if db.get(EngagementRow, engagement_id) is None:
                raise KeyError(engagement_id)
            scope_row = self._current_approved(db, engagement_id)
            scope = ScopeDocument.model_validate(scope_row.document) if scope_row is not None else None
            approvals = [
                ApprovalView(
                    id=row.id,
                    descriptor=row.descriptor,
                    expires_at=_aware(row.expires_at),
                    status=row.status,
                )
                for row in db.scalars(select(ApprovalRow).where(ApprovalRow.engagement_id == engagement_id)).all()
                if row.status == "approved"
            ]
            confirmed = {
                row.name
                for row in db.scalars(
                    select(PendingNameRow).where(
                        PendingNameRow.engagement_id == engagement_id,
                        PendingNameRow.status == "confirmed",
                    )
                ).all()
            }
            recent = 0
            if scope is not None and action in (LOW_IMPACT_ACTIVE, HUMAN_APPROVAL):
                start = window_start(when, scope.rate_limit.window_seconds)
                recent = sum(
                    1
                    for row in db.scalars(select(AuditRow).where(AuditRow.engagement_id == engagement_id)).all()
                    if row.decision == "allowed"
                    and row.action_class in (LOW_IMPACT_ACTIVE, HUMAN_APPROVAL)
                    and start < _aware(row.timestamp) <= when
                )
            decision = authorize(
                target,
                action,
                account,
                when,
                scope_id=scope_row.id if scope_row is not None else None,
                scope=scope,
                approvals=approvals,
                confirmed_names=confirmed,
                recent_active_allows=recent,
                local=local,
            )
            if decision.pending_name is not None:
                self._record_pending(db, engagement_id, decision.pending_name, decision.pending_parent, when)
            audit = AuditRow(
                id=str(uuid4()),
                timestamp=when,
                actor=actor,
                engagement_id=engagement_id,
                target=target,
                action_class=action,
                scope_or_approval_id=decision.approval_id or decision.scope_id,
                request_summary=request_summary,
                decision="allowed" if decision.allowed else "refused",
                reason=decision.reason,
            )
            db.add(audit)
            db.commit()
            return decision, audit.id

    def audit_count(self, engagement_id: str) -> int:
        with self.session() as db:
            return len(db.scalars(select(AuditRow).where(AuditRow.engagement_id == engagement_id)).all())

    def pending_for(self, engagement_id: str, name: str) -> PendingNameRow | None:
        normalized = normalize_name(name)
        with self.session() as db:
            return db.scalars(
                select(PendingNameRow).where(
                    PendingNameRow.engagement_id == engagement_id,
                    PendingNameRow.name == normalized,
                )
            ).first()

    def current_allowlist(self, engagement_id: str) -> list[str]:
        with self.session() as db:
            scope = self._current_scope(db, engagement_id)
            if scope is None:
                return []
            return list(ScopeDocument.model_validate(scope.document).allowlist)

    def _record_pending(
        self,
        db: Session,
        engagement_id: str,
        name: str,
        parent: str | None,
        when: datetime,
    ) -> None:
        existing = db.scalars(
            select(PendingNameRow).where(
                PendingNameRow.engagement_id == engagement_id,
                PendingNameRow.name == name,
            )
        ).first()
        if existing is not None:
            return
        db.add(
            PendingNameRow(
                id=str(uuid4()),
                engagement_id=engagement_id,
                name=name,
                parent_entry=parent,
                status="pending",
                observed_at=when,
            )
        )

    def _current_scope(self, db: Session, engagement_id: str) -> ScopeRow | None:
        return db.scalars(
            select(ScopeRow).where(ScopeRow.engagement_id == engagement_id, ScopeRow.current.is_(True))
        ).first()

    def _current_approved(self, db: Session, engagement_id: str) -> ScopeRow | None:
        scope = self._current_scope(db, engagement_id)
        if scope is None or scope.approved_at is None:
            return None
        return scope

    def _require_engagement(self, engagement_id: str) -> None:
        with self.session() as db:
            if db.get(EngagementRow, engagement_id) is None:
                raise KeyError(engagement_id)

    @staticmethod
    def _require_human(role: ActorRole) -> None:
        if role is not ActorRole.human:
            raise RoleRejected("agent role cannot approve")


def _aware(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value
