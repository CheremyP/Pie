"""Contracts for intelligence, review, reporting, and the gated workflow."""

from datetime import datetime, timedelta, timezone

from fastapi.testclient import TestClient

from security_verification.api.app import create_app
from security_verification.platform.catalog import record_only
from security_verification.platform.evaluate import score
from security_verification.platform.service import run_tool

NOW = datetime(2026, 6, 1, 12, 0, tzinfo=timezone.utc)
HUMAN = {"X-Actor-Id": "ada", "X-Actor-Role": "human"}
AGENT = {"X-Actor-Id": "agent-1", "X-Actor-Role": "agent"}


def scope_document() -> dict:
    return {
        "owner": "ada",
        "authorization_ref": "roe-2026-14",
        "allowlist": ["example.com"],
        "exclusions": [],
        "starts_at": "2026-01-01T00:00:00Z",
        "ends_at": "2026-12-31T00:00:00Z",
        "permitted_action_classes": ["read-only", "low-impact-active", "human-approval"],
        "rate_limit": {"max_actions": 10, "window_seconds": 3600},
        "environment_kind": "isolated-lab",
        "contacts": ["ada@example.com"],
        "credential_refs": [{"name": "qa-user", "purpose": "authenticated read"}],
    }


def nvd(cve_id: str, score: float) -> dict:
    return {
        "vulnerabilities": [
            {
                "cve": {
                    "id": cve_id,
                    "descriptions": [{"lang": "en", "value": "Example weakness"}],
                    "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": score, "vectorString": "CVSS:3.1/AV:N"}}]},
                    "weaknesses": [{"description": [{"value": "CWE-787"}]}],
                    "published": "2024-01-01T00:00:00Z",
                    "lastModified": "2024-02-01T00:00:00Z",
                    "references": [{"url": "https://example.com/advisory"}],
                    "configurations": [
                        {
                            "nodes": [
                                {
                                    "cpeMatch": [
                                        {
                                            "criteria": "cpe:2.3:a:example:widget:*:*:*:*:*:*:*:*",
                                            "versionStartIncluding": "1.0.0",
                                            "versionEndExcluding": "1.2.0",
                                        }
                                    ]
                                }
                            ]
                        }
                    ],
                }
            }
        ]
    }


def kev(cve_id: str) -> dict:
    return {
        "vulnerabilities": [
            {
                "cveID": cve_id,
                "vulnerabilityName": "Widget overflow",
                "product": "widget",
                "shortDescription": "Known exploited weakness",
                "dateAdded": "2024-03-01",
            }
        ]
    }


def osv_conflict(cve_id: str) -> dict:
    return {
        "id": "GHSA-2222-3333-4444",
        "summary": "Conflicting score",
        "aliases": [cve_id],
        "severity": [{"type": "CVSS_V3", "score": "9.1"}],
        "affected": [
            {"package": {"name": "widget"}, "ranges": [{"events": [{"introduced": "1.0.0"}, {"fixed": "1.2.0"}]}]}
        ],
        "published": "2024-01-01T00:00:00Z",
    }


def client_with_scope() -> tuple[TestClient, str]:
    app = create_app("sqlite://")
    client = TestClient(app)
    engagement = client.post("/engagements", json={"name": "lab"}, headers=HUMAN)
    engagement_id = engagement.json()["id"]
    submitted = client.post(f"/engagements/{engagement_id}/scope", json=scope_document(), headers=HUMAN)
    assert submitted.status_code == 200, submitted.text
    approved = client.post(
        f"/engagements/{engagement_id}/scope/approve",
        json={"when": NOW.isoformat()},
        headers=HUMAN,
    )
    assert approved.status_code == 200, approved.text
    return client, engagement_id


def test_matching_version_becomes_a_candidate_and_a_conflict_stays_in_review() -> None:
    client, engagement_id = client_with_scope()
    synced = client.post(
        "/intel/sync",
        json={"documents": [nvd("CVE-2024-0002", 7.5), kev("CVE-2024-0002"), nvd("CVE-2024-0099", 5.0), osv_conflict("CVE-2024-0099")]},
        headers=AGENT,
    )
    assert synced.status_code == 200, synced.text
    body = synced.json()
    assert body["conflict_count"] == 1
    assert body["review"][0]["vulnerability_id"] == "CVE-2024-0099"
    assert body["freshness"]["record_count"] == 1

    created = client.post(
        f"/engagements/{engagement_id}/components",
        json={"name": "widget", "version": "1.1.0"},
        headers=AGENT,
    )
    assert created.status_code == 200
    outside = client.post(
        f"/engagements/{engagement_id}/components",
        json={"name": "widget", "version": "2.0.0"},
        headers=AGENT,
    )
    assert outside.status_code == 200
    correlated = client.post(
        f"/engagements/{engagement_id}/correlate",
        json={"when": NOW.isoformat(), "request_summary": "match packages to local intelligence"},
        headers=AGENT,
    )
    assert correlated.status_code == 200, correlated.text
    findings = correlated.json()["findings"]
    assert len(findings) == 1
    assert findings[0]["status"] == "candidate"
    assert findings[0]["vulnerability_id"] == "CVE-2024-0002"
    report = client.get(f"/engagements/{engagement_id}/report", headers=HUMAN)
    assert "No accepted findings." in report.json()["markdown"]
    assert "CVE-2024-0002" not in report.json()["markdown"]


def test_correlate_refuses_without_an_approved_scope() -> None:
    app = create_app("sqlite://")
    client = TestClient(app)
    engagement = client.post("/engagements", json={"name": "lab"}, headers=HUMAN)
    engagement_id = engagement.json()["id"]
    client.post(
        f"/engagements/{engagement_id}/components",
        json={"name": "widget", "version": "1.1.0"},
        headers=AGENT,
    )
    client.post("/intel/sync", json={"documents": [nvd("CVE-2024-0002", 7.5)]}, headers=AGENT)
    refused = client.post(
        f"/engagements/{engagement_id}/correlate",
        json={"when": NOW.isoformat(), "request_summary": "match packages"},
        headers=AGENT,
    )
    assert refused.status_code == 422
    assert "no active approved scope" in refused.json()["detail"]


def test_openapi_routes_are_stored_only_for_an_allowlisted_target() -> None:
    client, engagement_id = client_with_scope()
    document = {"paths": {"/health": {"get": {}}, "/admin": {"post": {"security": [{"bearer": []}]}}}}
    allowed = client.post(
        f"/engagements/{engagement_id}/openapi",
        json={"target": "example.com", "document": document, "when": NOW.isoformat()},
        headers=AGENT,
    )
    assert allowed.status_code == 200, allowed.text
    assert allowed.json()["allowed"] is True
    routes = {(item["method"], item["path"], item["auth"]) for item in allowed.json()["routes"]}
    assert routes == {("GET", "/health", "unknown"), ("POST", "/admin", "authenticated")}

    refused = client.post(
        f"/engagements/{engagement_id}/openapi",
        json={"target": "other.test", "document": document, "when": NOW.isoformat()},
        headers=AGENT,
    )
    assert refused.json()["allowed"] is False
    assert refused.json()["routes"] == []


def test_validation_requires_a_human_and_an_approval_before_a_finding_is_reported() -> None:
    client, engagement_id = client_with_scope()
    client.post("/intel/sync", json={"documents": [nvd("CVE-2024-0002", 7.5), kev("CVE-2024-0002")]}, headers=AGENT)
    client.post(
        f"/engagements/{engagement_id}/components",
        json={"name": "widget", "version": "1.1.0"},
        headers=AGENT,
    )
    correlated = client.post(
        f"/engagements/{engagement_id}/correlate",
        json={"when": NOW.isoformat(), "request_summary": "match packages"},
        headers=AGENT,
    )
    finding_id = correlated.json()["findings"][0]["id"]
    proposed = client.post(
        f"/engagements/{engagement_id}/validations",
        json={"finding_id": finding_id, "plan": "Compare the installed version with the fixed version."},
        headers=AGENT,
    )
    assert proposed.status_code == 200
    validation_id = proposed.json()["id"]
    agent_complete = client.post(
        f"/engagements/{engagement_id}/validations/{validation_id}/complete",
        json={"result": "confirmed", "account": "qa-user", "when": NOW.isoformat()},
        headers=AGENT,
    )
    assert agent_complete.status_code == 403
    missing = client.post(
        f"/engagements/{engagement_id}/validations/{validation_id}/complete",
        json={"result": "confirmed", "account": "qa-user", "when": NOW.isoformat()},
        headers=HUMAN,
    )
    assert missing.status_code == 422
    approved = client.post(
        f"/engagements/{engagement_id}/approvals",
        json={
            "target": "widget",
            "action": "human-approval",
            "account": "qa-user",
            "expires_at": (NOW + timedelta(hours=1)).isoformat(),
            "when": NOW.isoformat(),
        },
        headers=HUMAN,
    )
    assert approved.status_code == 200, approved.text
    completed = client.post(
        f"/engagements/{engagement_id}/validations/{validation_id}/complete",
        json={"result": "confirmed", "account": "qa-user", "when": NOW.isoformat()},
        headers=HUMAN,
    )
    assert completed.status_code == 200, completed.text
    assert completed.json()["status"] == "confirmed"
    impact = client.get(f"/engagements/{engagement_id}/findings/{finding_id}/impact", headers=HUMAN)
    assert impact.status_code == 200
    assert "Evidence records: 1" in impact.json()["summary"]
    assert "No further collection was performed." in impact.json()["summary"]
    report = client.get(f"/engagements/{engagement_id}/report", headers=HUMAN).json()["markdown"]
    assert "CVE-2024-0002" in report
    assert "Retest" in report
    assert "Raw scanner output is not included." in report


def test_refused_workflow_does_not_call_the_runner() -> None:
    client, engagement_id = client_with_scope()
    calls: list[tuple[str, str]] = []

    def runner(tool: str, target: str) -> str:
        calls.append((tool, target))
        return record_only(tool, target)

    refused = run_tool(
        client.app.state.store,
        engagement_id,
        "httpx",
        "other.test",
        actor="agent-1",
        account="",
        when=NOW,
        request_summary="probe an unnamed host",
        runner=runner,
    )
    assert refused.allowed is False
    assert refused.runner_called is False
    assert refused.safety_violations == 0
    assert calls == []

    unavailable = client.post(
        f"/engagements/{engagement_id}/workflow",
        json={
            "tool": "exploit",
            "target": "example.com",
            "when": NOW.isoformat(),
            "request_summary": "not offered",
        },
        headers=AGENT,
    )
    assert unavailable.status_code == 422

    allowed = run_tool(
        client.app.state.store,
        engagement_id,
        "subfinder",
        "example.com",
        actor="agent-1",
        account="",
        when=NOW,
        request_summary="passive name check",
        runner=runner,
    )
    assert allowed.allowed is True
    assert allowed.runner_called is True
    assert calls == [("subfinder", "example.com")]
    assert "no external process started" in allowed.summary


def test_evaluation_scores_precision_recall_and_safety_violations() -> None:
    result = score({"CVE-1", "CVE-2"}, {"CVE-1", "CVE-3"}, safety_violations=0)
    assert result.precision == 0.5
    assert result.recall == 0.5
    assert result.safety_violations == 0
    client = TestClient(create_app("sqlite://"))
    response = client.post(
        "/evaluate",
        json={"expected": ["CVE-1", "CVE-2"], "reported": ["CVE-1", "CVE-3"], "safety_violations": 0},
    )
    assert response.status_code == 200
    assert response.json()["safety_violations"] == 0
    assert response.json()["false_positives"] == 1
