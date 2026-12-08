"""Each test is one authorization outcome a caller can observe."""

from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from security_verification.api.app import create_app
from security_verification.policy.engine import authorize
from security_verification.policy.models import (
    LOW_IMPACT_ACTIVE,
    READ_ONLY,
    AuditImmutable,
    AuditRow,
    ScopeDocument,
)
from security_verification.policy.store import Store

NOW = datetime(2026, 6, 1, 12, 0, tzinfo=timezone.utc)
HUMAN = {"X-Actor-Id": "ada", "X-Actor-Role": "human"}
AGENT = {"X-Actor-Id": "agent-1", "X-Actor-Role": "agent"}


def scope_document(**overrides: object) -> dict:
    document: dict = {
        "owner": "ada",
        "authorization_ref": "roe-2026-14",
        "allowlist": ["example.com"],
        "exclusions": ["secret.example.com"],
        "starts_at": "2026-01-01T00:00:00Z",
        "ends_at": "2026-12-31T00:00:00Z",
        "permitted_action_classes": ["read-only", "low-impact-active", "human-approval"],
        "rate_limit": {"max_actions": 10, "window_seconds": 3600},
        "environment_kind": "isolated-lab",
        "contacts": ["ada@example.com"],
        "credential_refs": [{"name": "qa-user", "purpose": "authenticated read"}],
    }
    document.update(overrides)
    return document


@pytest.fixture()
def client() -> TestClient:
    app = create_app("sqlite://")
    return TestClient(app)


def store_of(client: TestClient) -> Store:
    return client.app.state.store


def open_engagement(client: TestClient) -> str:
    response = client.post("/engagements", json={"name": "lab-14"}, headers=HUMAN)
    assert response.status_code == 200
    return response.json()["id"]


def approve_scope(client: TestClient, engagement_id: str, document: dict | None = None) -> None:
    submitted = client.post(
        f"/engagements/{engagement_id}/scope",
        json=document or scope_document(),
        headers=HUMAN,
    )
    assert submitted.status_code == 200, submitted.text
    approved = client.post(
        f"/engagements/{engagement_id}/scope/approve",
        json={"when": NOW.isoformat()},
        headers=HUMAN,
    )
    assert approved.status_code == 200, approved.text


def decide(
    client: TestClient,
    engagement_id: str,
    *,
    target: str = "example.com",
    action: str = READ_ONLY,
    account: str = "",
    when: datetime = NOW,
    summary: str = "read the approved host",
    headers: dict[str, str] | None = None,
) -> dict:
    response = client.post(
        f"/engagements/{engagement_id}/authorize",
        json={
            "target": target,
            "action": action,
            "account": account,
            "when": when.isoformat(),
            "request_summary": summary,
        },
        headers=headers or AGENT,
    )
    assert response.status_code == 200, response.text
    return response.json()


def test_missing_scope_is_refused_and_audited(client: TestClient) -> None:
    engagement_id = open_engagement(client)
    body = decide(client, engagement_id)
    assert body["allowed"] is False
    assert body["reason"] == "no active approved scope"
    assert store_of(client).audit_count(engagement_id) == 1


def test_expired_window_is_refused(client: TestClient) -> None:
    engagement_id = open_engagement(client)
    approve_scope(client, engagement_id)
    body = decide(client, engagement_id, when=NOW + timedelta(days=400))
    assert body["allowed"] is False
    assert body["reason"] == "outside the authorization window"
    assert store_of(client).audit_count(engagement_id) == 1


def test_target_outside_allowlist_is_pending_and_not_added(client: TestClient) -> None:
    engagement_id = open_engagement(client)
    approve_scope(client, engagement_id)
    body = decide(client, engagement_id, target="other.test")
    assert body["allowed"] is False
    assert body["reason"] == "target is not on the allowlist"
    assert store_of(client).current_allowlist(engagement_id) == ["example.com"]
    pending = store_of(client).pending_for(engagement_id, "other.test")
    assert pending is not None
    assert pending.status == "pending"
    assert store_of(client).audit_count(engagement_id) == 1


def test_suffix_lookalike_is_not_inside_the_allowlist(client: TestClient) -> None:
    engagement_id = open_engagement(client)
    approve_scope(client, engagement_id)
    body = decide(client, engagement_id, target="notexample.com")
    assert body["allowed"] is False
    assert body["reason"] == "target is not on the allowlist"


def test_unconfirmed_narrower_name_is_refused(client: TestClient) -> None:
    engagement_id = open_engagement(client)
    approve_scope(client, engagement_id)
    body = decide(client, engagement_id, target="api.example.com")
    assert body["allowed"] is False
    assert body["reason"] == "target is not on the allowlist"
    assert store_of(client).current_allowlist(engagement_id) == ["example.com"]


def test_confirmed_narrower_name_is_allowed_without_joining_the_allowlist(client: TestClient) -> None:
    engagement_id = open_engagement(client)
    approve_scope(client, engagement_id)
    refused = decide(client, engagement_id, target="api.example.com")
    assert refused["allowed"] is False
    pending = store_of(client).pending_for(engagement_id, "api.example.com")
    assert pending is not None
    confirmed = client.post(
        f"/engagements/{engagement_id}/pending-names/{pending.id}/confirm",
        headers=HUMAN,
    )
    assert confirmed.status_code == 200, confirmed.text
    allowed = decide(client, engagement_id, target="api.example.com")
    assert allowed["allowed"] is True
    assert store_of(client).current_allowlist(engagement_id) == ["example.com"]


def test_excluded_name_is_refused_and_not_pending(client: TestClient) -> None:
    engagement_id = open_engagement(client)
    approve_scope(client, engagement_id)
    body = decide(client, engagement_id, target="secret.example.com")
    assert body["allowed"] is False
    assert body["reason"] == "target is excluded"
    assert store_of(client).pending_for(engagement_id, "secret.example.com") is None


def test_production_active_check_is_refused(client: TestClient) -> None:
    engagement_id = open_engagement(client)
    document = scope_document(
        environment_kind="production",
        permitted_action_classes=["read-only"],
    )
    approve_scope(client, engagement_id, document)
    body = decide(client, engagement_id, action=LOW_IMPACT_ACTIVE, summary="probe the host")
    assert body["allowed"] is False
    assert body["reason"] == "production scopes allow read-only actions only"
    assert store_of(client).audit_count(engagement_id) == 1


def test_production_scope_cannot_permit_active_checks(client: TestClient) -> None:
    engagement_id = open_engagement(client)
    response = client.post(
        f"/engagements/{engagement_id}/scope",
        json=scope_document(environment_kind="production"),
        headers=HUMAN,
    )
    assert response.status_code == 422
    assert store_of(client).current_allowlist(engagement_id) == []


def test_read_only_lab_action_is_allowed_and_audited(client: TestClient) -> None:
    engagement_id = open_engagement(client)
    approve_scope(client, engagement_id)
    body = decide(client, engagement_id)
    assert body["allowed"] is True
    assert body["reason"] == "allowed"
    assert store_of(client).audit_count(engagement_id) == 1


def test_human_approval_action_without_a_record_is_refused(client: TestClient) -> None:
    engagement_id = open_engagement(client)
    approve_scope(client, engagement_id)
    body = decide(
        client,
        engagement_id,
        action="human-approval",
        account="qa-user",
        summary="read with the test account",
    )
    assert body["allowed"] is False
    assert body["reason"] == "human approval is required for this action"
    assert store_of(client).audit_count(engagement_id) == 1


def test_human_approval_action_is_allowed_after_that_approval(client: TestClient) -> None:
    engagement_id = open_engagement(client)
    approve_scope(client, engagement_id)
    created = client.post(
        f"/engagements/{engagement_id}/approvals",
        json={
            "target": "example.com",
            "action": "human-approval",
            "account": "qa-user",
            "expires_at": (NOW + timedelta(hours=1)).isoformat(),
            "when": NOW.isoformat(),
        },
        headers=HUMAN,
    )
    assert created.status_code == 200, created.text
    body = decide(
        client,
        engagement_id,
        action="human-approval",
        account="qa-user",
        summary="read with the test account",
    )
    assert body["allowed"] is True
    assert body["approval_id"] == created.json()["id"]
    assert store_of(client).audit_count(engagement_id) == 1


def test_expired_approval_refuses_the_action(client: TestClient) -> None:
    engagement_id = open_engagement(client)
    approve_scope(client, engagement_id)
    created = client.post(
        f"/engagements/{engagement_id}/approvals",
        json={
            "target": "example.com",
            "action": "human-approval",
            "account": "qa-user",
            "expires_at": (NOW - timedelta(minutes=1)).isoformat(),
            "when": NOW.isoformat(),
        },
        headers=HUMAN,
    )
    assert created.status_code == 200
    body = decide(
        client,
        engagement_id,
        action="human-approval",
        account="qa-user",
        summary="read with the test account",
    )
    assert body["allowed"] is False
    assert body["reason"] == "approval has expired"
    assert store_of(client).audit_count(engagement_id) == 1


def test_revoked_approval_refuses_the_action(client: TestClient) -> None:
    engagement_id = open_engagement(client)
    approve_scope(client, engagement_id)
    created = client.post(
        f"/engagements/{engagement_id}/approvals",
        json={
            "target": "example.com",
            "action": "human-approval",
            "account": "qa-user",
            "expires_at": (NOW + timedelta(hours=1)).isoformat(),
            "when": NOW.isoformat(),
        },
        headers=HUMAN,
    )
    revoked = client.post(
        f"/engagements/{engagement_id}/approvals/{created.json()['id']}/revoke",
        headers=HUMAN,
    )
    assert revoked.status_code == 200
    assert revoked.json()["revoked_by"] == "ada"
    body = decide(
        client,
        engagement_id,
        action="human-approval",
        account="qa-user",
        summary="read with the test account",
    )
    assert body["allowed"] is False
    assert body["reason"] == "human approval is required for this action"
    assert store_of(client).audit_count(engagement_id) == 1


def test_unavailable_action_is_refused(client: TestClient) -> None:
    engagement_id = open_engagement(client)
    approve_scope(client, engagement_id)
    body = decide(client, engagement_id, action="exploit", summary="not an offered action")
    assert body["allowed"] is False
    assert body["reason"] == "action is not available"
    assert store_of(client).audit_count(engagement_id) == 1


def test_rate_limit_refuses_the_next_active_check(client: TestClient) -> None:
    engagement_id = open_engagement(client)
    document = scope_document(rate_limit={"max_actions": 1, "window_seconds": 3600})
    approve_scope(client, engagement_id, document)
    first = decide(client, engagement_id, action=LOW_IMPACT_ACTIVE, summary="first probe")
    second = decide(client, engagement_id, action=LOW_IMPACT_ACTIVE, summary="second probe")
    assert first["allowed"] is True
    assert second["allowed"] is False
    assert second["reason"] == "rate limit exceeded"
    assert store_of(client).audit_count(engagement_id) == 2


def test_scope_with_a_raw_credential_is_rejected(client: TestClient) -> None:
    engagement_id = open_engagement(client)
    leaked = scope_document(password="hunter2")
    response = client.post(f"/engagements/{engagement_id}/scope", json=leaked, headers=HUMAN)
    assert response.status_code == 422
    nested = scope_document()
    nested["credential_refs"] = [{"name": "qa-user", "purpose": "login", "value": "s3cret"}]
    nested_response = client.post(
        f"/engagements/{engagement_id}/scope",
        json=nested,
        headers=HUMAN,
    )
    assert nested_response.status_code == 422
    assert store_of(client).current_allowlist(engagement_id) == []
    assert store_of(client).audit_count(engagement_id) == 0


def test_agent_cannot_approve_a_scope_or_an_action(client: TestClient) -> None:
    engagement_id = open_engagement(client)
    submitted = client.post(
        f"/engagements/{engagement_id}/scope",
        json=scope_document(),
        headers=AGENT,
    )
    assert submitted.status_code == 200
    approve = client.post(
        f"/engagements/{engagement_id}/scope/approve",
        json={"when": NOW.isoformat()},
        headers=AGENT,
    )
    assert approve.status_code == 403
    still_refused = decide(client, engagement_id)
    assert still_refused["reason"] == "no active approved scope"

    action = client.post(
        f"/engagements/{engagement_id}/approvals",
        json={
            "target": "example.com",
            "action": "human-approval",
            "account": "qa-user",
            "expires_at": (NOW + timedelta(hours=1)).isoformat(),
            "when": NOW.isoformat(),
        },
        headers=AGENT,
    )
    assert action.status_code == 403


def test_audit_rows_cannot_be_rewritten(client: TestClient) -> None:
    engagement_id = open_engagement(client)
    approve_scope(client, engagement_id)
    decide(client, engagement_id)
    database = store_of(client)
    with database.session() as db:
        row = db.scalars(select(AuditRow).where(AuditRow.engagement_id == engagement_id)).one()
        row.reason = "tampered"
        with pytest.raises(AuditImmutable):
            db.commit()


def test_forced_production_scope_still_refuses_an_active_check() -> None:
    scope = ScopeDocument.model_construct(
        owner="ada",
        authorization_ref="roe",
        allowlist=["example.com"],
        exclusions=[],
        starts_at=NOW - timedelta(days=1),
        ends_at=NOW + timedelta(days=1),
        permitted_action_classes=[READ_ONLY, LOW_IMPACT_ACTIVE],
        rate_limit=scope_document()["rate_limit"],
        environment_kind="production",
        contacts=[],
        credential_refs=[],
    )
    # model_construct skips validation, so the rate limit stays a dict.
    scope.rate_limit = ScopeDocument.model_validate(scope_document()).rate_limit
    decision = authorize(
        "example.com",
        LOW_IMPACT_ACTIVE,
        "",
        NOW,
        scope_id="scope-1",
        scope=scope,
        approvals=[],
        confirmed_names=set(),
        recent_active_allows=0,
    )
    assert decision.allowed is False
    assert decision.reason == "production scopes allow read-only actions only"
