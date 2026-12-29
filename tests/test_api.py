"""FastAPI dashboard and REST endpoint tests."""

from fastapi.testclient import TestClient

from cleargrc.models import PolicyIn, RiskIn, VendorIn
from cleargrc.seed import seed_demo


def test_dashboard_and_openapi(client: TestClient):
    home = client.get("/")
    assert home.status_code == 200
    assert "ClearGRC" in home.text
    docs = client.get("/docs")
    assert docs.status_code == 200
    openapi = client.get("/openapi.json")
    assert openapi.status_code == 200
    paths = openapi.json()["paths"]
    for path in [
        "/api/v1/status",
        "/api/v1/frameworks",
        "/api/v1/checks/run",
        "/api/v1/evidence",
        "/api/v1/risks",
        "/api/v1/vendors",
        "/api/v1/policies",
    ]:
        assert path in paths


def test_status_frameworks_and_scan(client: TestClient):
    seed_demo()
    frameworks = client.get("/api/v1/frameworks")
    assert frameworks.status_code == 200
    ids = {item["id"] for item in frameworks.json()["frameworks"]}
    assert ids == {"iso27001", "uk_gdpr", "soc2", "cyber_essentials"}

    scan = client.post("/api/v1/checks/run", json={"suites": ["local", "policy"]})
    assert scan.status_code == 200
    body = scan.json()
    assert "overall_readiness" in body
    assert body["checks"]

    status = client.get("/api/v1/status")
    assert status.status_code == 200
    assert status.json()["frameworks"]
    evidence = client.get("/api/v1/evidence")
    assert evidence.status_code == 200
    assert evidence.json()["evidence"]
    assert all(item["verified"] for item in evidence.json()["evidence"])


def test_risk_vendor_policy_crud(client: TestClient):
    created = client.post("/api/v1/risks", json=RiskIn(title="API risk").model_dump(mode="json"))
    assert created.status_code == 200
    risk_id = created.json()["id"]
    listed = client.get("/api/v1/risks")
    assert any(item["id"] == risk_id for item in listed.json()["risks"])
    updated = client.put(
        f"/api/v1/risks/{risk_id}",
        json=RiskIn(title="API risk updated", residual_likelihood=1, residual_impact=1).model_dump(mode="json"),
    )
    assert updated.json()["title"] == "API risk updated"
    deleted = client.delete(f"/api/v1/risks/{risk_id}")
    assert deleted.status_code == 200

    vendor = client.post("/api/v1/vendors", json=VendorIn(name="API Vendor").model_dump(mode="json"))
    assert vendor.status_code == 200
    vendor_id = vendor.json()["id"]
    assert client.get("/api/v1/vendors").json()["vendors"]
    assert client.delete(f"/api/v1/vendors/{vendor_id}").status_code == 200

    policy = client.post("/api/v1/policies", json=PolicyIn(title="API Policy").model_dump(mode="json"))
    assert policy.status_code == 200
    policy_id = policy.json()["id"]
    assert client.get("/api/v1/policies").json()["policies"]
    assert client.delete(f"/api/v1/policies/{policy_id}").status_code == 200


def test_export_endpoints(client: TestClient):
    json_export = client.get("/api/v1/export.json")
    assert json_export.status_code == 200
    assert json_export.json()["product"] == "ClearGRC"
    csv_export = client.get("/api/v1/export.csv")
    assert csv_export.status_code == 200
    assert "check_id" in csv_export.text
