import re

from fastapi import FastAPI


app = FastAPI(
    title="CI/CD Container Release Gate",
    version="1.0.0",
)


FULL_SHA_PATTERN = re.compile(r"^[0-9a-f]{40}$")


@app.get("/")
def health_check():
    return {
        "service": "release-gate",
        "status": "ok",
    }


@app.post("/release-gate")
def release_gate(payload: dict):
    violations = []

    target = payload.get("target")
    event = payload.get("event")
    ref = payload.get("ref")

    workflow = payload.get("workflow") or {}
    image = payload.get("image") or {}

    # ---------------------------------------------------------
    # 1. Permissions must be exactly least privilege.
    # ---------------------------------------------------------
    required_permissions = {
        "contents": "read",
        "packages": "write",
        "id-token": "none",
    }

    permissions = workflow.get("permissions") or {}

    if permissions != required_permissions:
        violations.append("EXCESS_PERMISSION")

    # ---------------------------------------------------------
    # 2. Pull requests must use pull_request.
    # ---------------------------------------------------------
    if event == "pull_request":
        if workflow.get("trigger") != "pull_request":
            violations.append("UNSAFE_PR_TRIGGER")

    # ---------------------------------------------------------
    # 3. Tests must pass and the complete matrix must finish.
    # ---------------------------------------------------------
    tests_are_incomplete = (
        workflow.get("testsPassed") is not True
        or workflow.get("matrixComplete") is not True
        or workflow.get("failFast") is not False
    )

    if tests_are_incomplete:
        violations.append("TESTS_INCOMPLETE")

    # ---------------------------------------------------------
    # 4. Validate GitHub Action references.
    # ---------------------------------------------------------
    for action in workflow.get("actions", []):
        owner = action.get("owner")
        action_ref = action.get("ref", "")

        # Actions owned by "actions" may use a version tag such as v4.
        # Third-party actions must use a lowercase 40-character SHA.
        if owner != "actions":
            if not FULL_SHA_PATTERN.fullmatch(action_ref):
                violations.append("MUTABLE_ACTION")
                break

    # ---------------------------------------------------------
    # 5. Validate container image properties.
    # ---------------------------------------------------------
    if image.get("multiStage") is not True:
        violations.append("SINGLE_STAGE_IMAGE")

    if image.get("runsAsRoot") is not False:
        violations.append("ROOT_RUNTIME")

    if image.get("secretMode") not in {"none", "buildkit"}:
        violations.append("SECRET_IN_LAYER")

    if image.get("criticalVulnerabilities") != 0:
        violations.append("CRITICAL_CVE")

    if image.get("digestPinned") is not True:
        violations.append("UNPINNED_IMAGE")

    # ---------------------------------------------------------
    # 6. Validate production-only requirements.
    # ---------------------------------------------------------
    if target == "production":
        if event != "push" or ref != "refs/heads/main":
            violations.append("INVALID_PRODUCTION_REF")

        if workflow.get("environmentApproval") is not True:
            violations.append("APPROVAL_REQUIRED")

    # Remove duplicate codes while preserving order.
    violations = list(dict.fromkeys(violations))

    decision = "promote" if len(violations) == 0 else "block"

    return {
        "decision": decision,
        "violations": violations,
    }