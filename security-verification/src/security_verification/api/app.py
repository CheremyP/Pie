"""HTTP API. Approve and revoke are human-only. Authorize records every decision."""

from __future__ import annotations

import tempfile
from datetime import datetime
from pathlib import Path

from fastapi import Body, FastAPI, Header, HTTPException
from pydantic import BaseModel, Field

from security_verification.api.platform import install_platform_routes
from security_verification.policy.models import ActorRole, ScopeRejected
from security_verification.policy.store import RoleRejected, Store


class EngagementBody(BaseModel):
    name: str = Field(min_length=1)


class AuthorizeBody(BaseModel):
    target: str = Field(min_length=1)
    action: str = Field(min_length=1)
    account: str = ""
    when: datetime
    request_summary: str = Field(min_length=1)


class ApprovalBody(BaseModel):
    target: str = Field(min_length=1)
    action: str = Field(min_length=1)
    account: str = ""
    expires_at: datetime
    when: datetime


class WhenBody(BaseModel):
    when: datetime


def create_app(database_url: str, data_dir: str | None = None) -> FastAPI:
    app = FastAPI(title="Security verification policy")
    app.state.store = Store(database_url)
    app.state.data_dir = Path(data_dir) if data_dir is not None else Path(tempfile.mkdtemp(prefix="sv-intel-"))

    def actor(actor_id: str | None, actor_role: str | None) -> tuple[str, ActorRole]:
        if not actor_id or not actor_role:
            raise HTTPException(status_code=400, detail="X-Actor-Id and X-Actor-Role are required")
        try:
            role = ActorRole(actor_role)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail="X-Actor-Role must be human or agent") from exc
        return actor_id, role

    def store() -> Store:
        return app.state.store

    @app.post("/engagements")
    def create_engagement(
        body: EngagementBody,
        x_actor_id: str | None = Header(default=None),
        x_actor_role: str | None = Header(default=None),
    ) -> dict[str, str]:
        actor(x_actor_id, x_actor_role)
        row = store().create_engagement(body.name)
        return {"id": row.id, "status": row.status}

    @app.post("/engagements/{engagement_id}/scope")
    def submit_scope(
        engagement_id: str,
        body: dict = Body(),
        x_actor_id: str | None = Header(default=None),
        x_actor_role: str | None = Header(default=None),
    ) -> dict[str, str | None]:
        actor_id, _role = actor(x_actor_id, x_actor_role)
        try:
            row = store().submit_scope(engagement_id, body, actor=actor_id)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail="engagement not found") from exc
        except ScopeRejected as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        return {"id": row.id, "approved_by": row.approved_by}

    @app.post("/engagements/{engagement_id}/scope/approve")
    def approve_scope(
        engagement_id: str,
        body: WhenBody,
        x_actor_id: str | None = Header(default=None),
        x_actor_role: str | None = Header(default=None),
    ) -> dict[str, str | None]:
        actor_id, role = actor(x_actor_id, x_actor_role)
        try:
            row = store().approve_scope(engagement_id, actor=actor_id, role=role, when=body.when)
        except RoleRejected as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except KeyError as exc:
            raise HTTPException(status_code=404, detail="scope not found") from exc
        return {"id": row.id, "approved_by": row.approved_by}

    @app.post("/engagements/{engagement_id}/authorize")
    def authorize_action(
        engagement_id: str,
        body: AuthorizeBody,
        x_actor_id: str | None = Header(default=None),
        x_actor_role: str | None = Header(default=None),
    ) -> dict[str, str | bool | None]:
        actor_id, _role = actor(x_actor_id, x_actor_role)
        try:
            decision, audit_id = store().authorize(
                engagement_id,
                body.target,
                body.action,
                body.account,
                body.when,
                actor=actor_id,
                request_summary=body.request_summary,
            )
        except KeyError as exc:
            raise HTTPException(status_code=404, detail="engagement not found") from exc
        return {
            "allowed": decision.allowed,
            "reason": decision.reason,
            "audit_id": audit_id,
            "approval_id": decision.approval_id,
        }

    @app.post("/engagements/{engagement_id}/approvals")
    def approve_action(
        engagement_id: str,
        body: ApprovalBody,
        x_actor_id: str | None = Header(default=None),
        x_actor_role: str | None = Header(default=None),
    ) -> dict[str, str]:
        actor_id, role = actor(x_actor_id, x_actor_role)
        try:
            row = store().approve_action(
                engagement_id,
                target=body.target,
                action=body.action,
                account=body.account,
                expires_at=body.expires_at,
                actor=actor_id,
                role=role,
                when=body.when,
            )
        except RoleRejected as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except KeyError as exc:
            raise HTTPException(status_code=404, detail="engagement not found") from exc
        except ScopeRejected as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        return {"id": row.id, "status": row.status}

    @app.post("/engagements/{engagement_id}/approvals/{approval_id}/revoke")
    def revoke_action(
        engagement_id: str,
        approval_id: str,
        x_actor_id: str | None = Header(default=None),
        x_actor_role: str | None = Header(default=None),
    ) -> dict[str, str]:
        actor_id, role = actor(x_actor_id, x_actor_role)
        try:
            row = store().revoke_action(engagement_id, approval_id, actor=actor_id, role=role)
        except RoleRejected as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except KeyError as exc:
            raise HTTPException(status_code=404, detail="approval not found") from exc
        return {"id": row.id, "status": row.status, "revoked_by": row.revoked_by or ""}

    @app.post("/engagements/{engagement_id}/pending-names/{pending_id}/confirm")
    def confirm_pending(
        engagement_id: str,
        pending_id: str,
        x_actor_id: str | None = Header(default=None),
        x_actor_role: str | None = Header(default=None),
    ) -> dict[str, str]:
        actor_id, role = actor(x_actor_id, x_actor_role)
        try:
            row = store().confirm_pending(engagement_id, pending_id, actor=actor_id, role=role)
        except RoleRejected as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except KeyError as exc:
            raise HTTPException(status_code=404, detail="pending name not found") from exc
        except ScopeRejected as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        return {"id": row.id, "status": row.status}

    install_platform_routes(app)
    return app
