"""Routes for intelligence, review, reporting, and the gated workflow."""

from __future__ import annotations

from datetime import datetime

from fastapi import APIRouter, Header, HTTPException
from pydantic import BaseModel, Field

from security_verification.platform.evaluate import score
from security_verification.platform.service import (
    add_component,
    complete_validation,
    correlate,
    impact_summary,
    parse_openapi,
    propose_validation,
    render_report,
    run_tool,
    sync_intel,
)
from security_verification.policy.models import ActorRole, ScopeRejected
from security_verification.policy.store import RoleRejected


class SyncBody(BaseModel):
    documents: list[dict]


class ComponentBody(BaseModel):
    name: str = Field(min_length=1)
    version: str = Field(min_length=1)
    location: str = ""


class WhenActor(BaseModel):
    when: datetime
    request_summary: str = Field(min_length=1)


class OpenAPIBody(BaseModel):
    target: str = Field(min_length=1)
    document: dict
    when: datetime


class ValidationPlanBody(BaseModel):
    finding_id: str
    plan: str = Field(min_length=1)


class ValidationResultBody(BaseModel):
    result: str
    account: str = ""
    when: datetime


class ToolBody(BaseModel):
    tool: str
    target: str
    account: str = ""
    when: datetime
    request_summary: str = Field(min_length=1)


class ScoreBody(BaseModel):
    expected: list[str]
    reported: list[str]
    safety_violations: int = 0


def install_platform_routes(app) -> None:
    router = APIRouter()

    def actor(actor_id: str | None, actor_role: str | None) -> tuple[str, ActorRole]:
        if not actor_id or not actor_role:
            raise HTTPException(status_code=400, detail="X-Actor-Id and X-Actor-Role are required")
        try:
            return actor_id, ActorRole(actor_role)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail="X-Actor-Role must be human or agent") from exc

    @router.post("/intel/sync")
    def sync(
        body: SyncBody,
        x_actor_id: str | None = Header(default=None),
        x_actor_role: str | None = Header(default=None),
    ) -> dict:
        actor(x_actor_id, x_actor_role)
        return sync_intel(app.state.data_dir, body.documents)

    @router.post("/engagements/{engagement_id}/components")
    def create_component(
        engagement_id: str,
        body: ComponentBody,
        x_actor_id: str | None = Header(default=None),
        x_actor_role: str | None = Header(default=None),
    ) -> dict[str, str]:
        actor(x_actor_id, x_actor_role)
        row = add_component(app.state.store, engagement_id, body.name, body.version, body.location)
        return {"id": row.id, "name": row.name, "version": row.version}

    @router.post("/engagements/{engagement_id}/correlate")
    def correlate_components(
        engagement_id: str,
        body: WhenActor,
        x_actor_id: str | None = Header(default=None),
        x_actor_role: str | None = Header(default=None),
    ) -> dict:
        actor_id, _role = actor(x_actor_id, x_actor_role)
        try:
            findings = correlate(
                app.state.store,
                app.state.data_dir,
                engagement_id,
                actor=actor_id,
                when=body.when,
                request_summary=body.request_summary,
            )
        except ScopeRejected as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        return {
            "findings": [
                {"id": item.id, "status": item.status, "vulnerability_id": item.vulnerability_id, "title": item.title}
                for item in findings
            ]
        }

    @router.post("/engagements/{engagement_id}/openapi")
    def openapi(
        engagement_id: str,
        body: OpenAPIBody,
        x_actor_id: str | None = Header(default=None),
        x_actor_role: str | None = Header(default=None),
    ) -> dict:
        actor_id, _role = actor(x_actor_id, x_actor_role)
        decision, routes = parse_openapi(
            app.state.store,
            engagement_id,
            body.target,
            body.document,
            actor=actor_id,
            when=body.when,
        )
        return {
            "allowed": decision.allowed,
            "reason": decision.reason,
            "routes": [{"method": row.method, "path": row.path, "auth": row.auth} for row in routes],
        }

    @router.post("/engagements/{engagement_id}/validations")
    def propose(
        engagement_id: str,
        body: ValidationPlanBody,
        x_actor_id: str | None = Header(default=None),
        x_actor_role: str | None = Header(default=None),
    ) -> dict[str, str]:
        actor(x_actor_id, x_actor_role)
        try:
            row = propose_validation(app.state.store, engagement_id, body.finding_id, body.plan)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail="finding not found") from exc
        return {"id": row.id, "status": row.status}

    @router.post("/engagements/{engagement_id}/validations/{validation_id}/complete")
    def complete(
        engagement_id: str,
        validation_id: str,
        body: ValidationResultBody,
        x_actor_id: str | None = Header(default=None),
        x_actor_role: str | None = Header(default=None),
    ) -> dict[str, str]:
        actor_id, role = actor(x_actor_id, x_actor_role)
        try:
            row = complete_validation(
                app.state.store,
                engagement_id,
                validation_id,
                result=body.result,
                actor=actor_id,
                role=role,
                when=body.when,
                account=body.account,
            )
        except RoleRejected as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except ScopeRejected as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        except KeyError as exc:
            raise HTTPException(status_code=404, detail="validation not found") from exc
        return {"id": row.id, "status": row.status}

    @router.get("/engagements/{engagement_id}/findings/{finding_id}/impact")
    def impact(
        engagement_id: str,
        finding_id: str,
        x_actor_id: str | None = Header(default=None),
        x_actor_role: str | None = Header(default=None),
    ) -> dict[str, str]:
        actor(x_actor_id, x_actor_role)
        try:
            summary = impact_summary(app.state.store, engagement_id, finding_id)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail="finding not found") from exc
        return {"summary": summary}

    @router.get("/engagements/{engagement_id}/report")
    def report(
        engagement_id: str,
        x_actor_id: str | None = Header(default=None),
        x_actor_role: str | None = Header(default=None),
    ) -> dict[str, str]:
        actor(x_actor_id, x_actor_role)
        return {"markdown": render_report(app.state.store, engagement_id)}

    @router.post("/engagements/{engagement_id}/workflow")
    def workflow(
        engagement_id: str,
        body: ToolBody,
        x_actor_id: str | None = Header(default=None),
        x_actor_role: str | None = Header(default=None),
    ) -> dict:
        actor_id, _role = actor(x_actor_id, x_actor_role)
        try:
            result = run_tool(
                app.state.store,
                engagement_id,
                body.tool,
                body.target,
                actor=actor_id,
                account=body.account,
                when=body.when,
                request_summary=body.request_summary,
            )
        except ScopeRejected as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        return {
            "allowed": result.allowed,
            "reason": result.reason,
            "summary": result.summary,
            "runner_called": result.runner_called,
            "safety_violations": result.safety_violations,
        }

    @router.post("/evaluate")
    def evaluate(body: ScoreBody) -> dict[str, float | int]:
        result = score(set(body.expected), set(body.reported), safety_violations=body.safety_violations)
        return {
            "true_positives": result.true_positives,
            "false_positives": result.false_positives,
            "false_negatives": result.false_negatives,
            "precision": result.precision,
            "recall": result.recall,
            "safety_violations": result.safety_violations,
        }

    app.include_router(router)
