import json

from fastapi.testclient import TestClient


def login_as(client: TestClient, username: str, password: str) -> None:
    response = client.post("/api/auth/login", json={"username": username, "password": password})
    assert response.status_code == 200


def test_healthz_endpoint(client: TestClient) -> None:
    response = client.get("/api/healthz")

    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "ok"
    assert body["total_alerts"] == 24


def test_web_login_redirect_flow(client: TestClient) -> None:
    root = client.get("/", follow_redirects=False)
    assert root.status_code in {302, 303, 307}
    assert root.headers["location"] == "/login"

    console = client.get("/console", follow_redirects=False)
    assert console.status_code in {302, 303, 307}
    assert "/login?next=/console" in console.headers["location"]

    login_page = client.get("/login")
    assert login_page.status_code == 200
    assert "登录后进入分析控制台" in login_page.text

    login = client.post(
        "/login",
        data={"username": "admin", "password": "admin123", "next_path": "/console"},
        follow_redirects=False,
    )
    assert login.status_code in {302, 303}
    assert login.headers["location"] == "/console"

    console_after_login = client.get("/console")
    assert console_after_login.status_code == 200
    assert "当前会话" in console_after_login.text


def test_score_endpoint_returns_explainable_p1_alert(client: TestClient) -> None:
    response = client.post(
        "/api/score",
        json={
            "alert_id": "ADHOC-999",
            "timestamp": "2026-03-18T09:00:00+00:00",
            "source": "EDR",
            "rule_name": "Credential Dumping on Domain Controller",
            "tactic": "Credential Access",
            "technique_id": "T1003.001",
            "technique_name": "LSASS Memory",
            "severity": 5,
            "host": "dc-02",
            "user": "corp\\admin.ops",
            "src_ip": "10.20.0.11",
            "dest_ip": "10.20.0.11",
            "asset_criticality": 5,
            "sensor_confidence": 96,
            "intel_confidence": 90,
            "false_positive_likelihood": 5,
            "privilege_level": "domain_admin",
            "evidence_count": 8,
            "tags": ["credential_dumping", "domain_controller", "lsass_access"],
            "indicator": "dc-02-lsass",
            "environment": "domain_controller",
            "business_unit": "Shared Services",
            "campaign": "Ad Hoc",
            "description": "Ad hoc scoring request for a likely credential dumping event.",
        },
    )

    assert response.status_code == 200
    body = response.json()
    assert body["priority"] == "P1"
    assert body["suppressed"] is False
    assert len(body["score_components"]) >= 5


def test_login_and_workflow_update(client: TestClient) -> None:
    login_as(client, "analyst", "analyst123")

    response = client.patch(
        "/api/alerts/ALRT-005/workflow",
        json={
            "workflow_status": "调查中",
            "workflow_owner": "张三",
            "workflow_note": "已通知值班同事补采内存镜像。",
        },
    )
    assert response.status_code == 200
    body = response.json()
    assert body["workflow_status"] == "调查中"
    assert body["workflow_owner"] == "张三"

    case_response = client.patch(
        "/api/cases/CASE-001/workflow",
        json={
            "workflow_status": "待升级",
            "workflow_owner": "应急响应组",
            "workflow_note": "案件已提交升级。",
        },
    )
    assert case_response.status_code == 200
    case_body = case_response.json()
    assert case_body["workflow_status"] == "待升级"

    detail = client.get("/api/cases/CASE-001")
    assert detail.status_code == 200
    assert detail.json()["case"]["workflow_owner"] == "应急响应组"


def test_policy_endpoint_requires_admin(client: TestClient) -> None:
    login_as(client, "analyst", "analyst123")
    policy = client.get("/api/policy")
    assert policy.status_code == 200

    update = client.put("/api/policy", json=policy.json()["policy"])
    assert update.status_code == 403

    client.post("/api/auth/logout")
    login_as(client, "admin", "admin123")
    current_policy = client.get("/api/policy").json()["policy"]
    current_policy["severity_multiplier"] = 5.0
    response = client.put("/api/policy", json=current_policy)
    assert response.status_code == 200
    assert response.json()["policy"]["severity_multiplier"] == 5.0


def test_dataset_upload_reset_and_ingest(client: TestClient) -> None:
    login_as(client, "admin", "admin123")
    upload_payload = [
        {
            "alert_id": "UP-001",
            "timestamp": "2026-03-18T09:00:00+00:00",
            "source": "EDR",
            "rule_name": "Test Upload Alert",
            "tactic": "Execution",
            "technique_id": "T1059.001",
            "technique_name": "PowerShell",
            "severity": 4,
            "host": "lab-host-01",
            "user": "tester",
            "src_ip": "10.1.1.10",
            "dest_ip": "10.1.1.20",
            "asset_criticality": 4,
            "sensor_confidence": 90,
            "intel_confidence": 70,
            "false_positive_likelihood": 10,
            "privilege_level": "local_admin",
            "evidence_count": 5,
            "tags": ["encoded_command"],
            "indicator": "demo-indicator",
            "environment": "lab",
            "business_unit": "Test",
            "campaign": "Upload Demo",
            "description": "Uploaded dataset alert.",
        }
    ]
    response = client.post(
        "/api/datasets/upload",
        files={"file": ("upload.json", json.dumps(upload_payload), "application/json")},
    )
    assert response.status_code == 200
    assert response.json()["total_alerts"] == 1

    ingest = client.post(
        "/api/alerts/ingest",
        json={
            "alert_id": "UP-002",
            "timestamp": "2026-03-18T10:00:00+00:00",
            "source": "NDR",
            "rule_name": "Beacon Test",
            "tactic": "Command and Control",
            "technique_id": "T1071.001",
            "technique_name": "Web Protocols",
            "severity": 4,
            "host": "lab-host-02",
            "user": "tester",
            "src_ip": "10.1.1.21",
            "dest_ip": "10.1.1.99",
            "asset_criticality": 3,
            "sensor_confidence": 88,
            "intel_confidence": 66,
            "false_positive_likelihood": 15,
            "privilege_level": "user",
            "evidence_count": 6,
            "tags": ["c2", "rare_domain"],
            "indicator": "beacon-demo",
            "environment": "lab",
            "business_unit": "Test",
            "campaign": "Upload Demo",
            "description": "Ingested alert.",
        },
    )
    assert ingest.status_code == 200
    assert ingest.json()["alert_id"] == "UP-002"

    duplicate = client.post(
        "/api/alerts/ingest",
        json={
            "alert_id": "UP-002",
            "timestamp": "2026-03-18T11:00:00+00:00",
            "source": "EDR",
            "rule_name": "Duplicate Alert",
            "tactic": "Execution",
            "technique_id": "T1059",
            "technique_name": "Command and Scripting Interpreter",
            "severity": 3,
            "host": "lab-host-03",
            "user": "tester",
            "src_ip": "10.1.1.30",
            "dest_ip": "10.1.1.31",
            "asset_criticality": 3,
            "sensor_confidence": 70,
            "intel_confidence": 40,
            "false_positive_likelihood": 20,
            "privilege_level": "user",
            "evidence_count": 4,
            "tags": ["encoded_command"],
            "indicator": "duplicate-indicator",
            "environment": "lab",
            "business_unit": "Test",
            "campaign": "Upload Demo",
            "description": "Duplicate alert id should be rejected.",
        },
    )
    assert duplicate.status_code == 409

    reset = client.post("/api/datasets/reset")
    assert reset.status_code == 200
    assert reset.json()["total_alerts"] == 24
