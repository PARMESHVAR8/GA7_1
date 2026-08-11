from fastapi.testclient import TestClient

from app.main import app


client = TestClient(app)


SAFE_PREVIEW_PAYLOAD = {
    "target": "preview",
    "event": "pull_request",
    "ref": "refs/pull/10/merge",
    "workflow": {
        "trigger": "pull_request",
        "permissions": {
            "contents": "read",
            "packages": "write",
            "id-token": "none",
        },
        "testsPassed": True,
        "matrixComplete": True,
        "failFast": False,
        "actions": [
            {
                "owner": "actions",
                "name": "checkout",
                "ref": "v4",
            },
            {
                "owner": "docker",
                "name": "build-push-action",
                "ref": "0123456789abcdef0123456789abcdef01234567",
            },
        ],
    },
    "image": {
        "multiStage": True,
        "runsAsRoot": False,
        "secretMode": "none",
        "criticalVulnerabilities": 0,
        "digestPinned": True,
    },
}


def test_health_check():
    response = client.get("/")

    assert response.status_code == 200
    assert response.json()["status"] == "ok"


def test_safe_preview_is_promoted():
    response = client.post(
        "/release-gate",
        json=SAFE_PREVIEW_PAYLOAD,
    )

    assert response.status_code == 200
    assert response.json() == {
        "decision": "promote",
        "violations": [],
    }


def test_multiple_failures_are_returned():
    payload = {
        **SAFE_PREVIEW_PAYLOAD,
        "workflow": {
            **SAFE_PREVIEW_PAYLOAD["workflow"],
            "permissions": {
                "contents": "write",
            },
            "trigger": "pull_request_target",
            "testsPassed": False,
            "matrixComplete": False,
            "failFast": True,
            "actions": [
                {
                    "owner": "docker",
                    "name": "build-push-action",
                    "ref": "v6",
                }
            ],
        },
        "image": {
            "multiStage": False,
            "runsAsRoot": True,
            "secretMode": "copy",
            "criticalVulnerabilities": 2,
            "digestPinned": False,
        },
    }

    response = client.post(
        "/release-gate",
        json=payload,
    )

    body = response.json()

    expected_codes = {
        "EXCESS_PERMISSION",
        "UNSAFE_PR_TRIGGER",
        "TESTS_INCOMPLETE",
        "MUTABLE_ACTION",
        "SINGLE_STAGE_IMAGE",
        "ROOT_RUNTIME",
        "SECRET_IN_LAYER",
        "CRITICAL_CVE",
        "UNPINNED_IMAGE",
    }

    assert body["decision"] == "block"
    assert set(body["violations"]) == expected_codes


def test_production_requires_main_push_and_approval():
    payload = {
        **SAFE_PREVIEW_PAYLOAD,
        "target": "production",
        "event": "pull_request",
        "ref": "refs/pull/10/merge",
        "workflow": {
            **SAFE_PREVIEW_PAYLOAD["workflow"],
            "environmentApproval": False,
        },
    }

    response = client.post(
        "/release-gate",
        json=payload,
    )

    body = response.json()

    assert body["decision"] == "block"
    assert "INVALID_PRODUCTION_REF" in body["violations"]
    assert "APPROVAL_REQUIRED" in body["violations"]


def test_safe_production_is_promoted():
    payload = {
        **SAFE_PREVIEW_PAYLOAD,
        "target": "production",
        "event": "push",
        "ref": "refs/heads/main",
        "workflow": {
            **SAFE_PREVIEW_PAYLOAD["workflow"],
            "trigger": "push",
            "environmentApproval": True,
        },
    }

    response = client.post(
        "/release-gate",
        json=payload,
    )

    assert response.status_code == 200
    assert response.json() == {
        "decision": "promote",
        "violations": [],
    }