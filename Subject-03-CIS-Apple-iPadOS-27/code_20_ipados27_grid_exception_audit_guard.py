# Topic: iPadOS 27 CIS GRID Governance, Lab Pilot & Exception Documentation Guard
# Keywords/Synonyms: CIS v1.0.0 GRIDs, Exceptions, LabPilot, CIS-CAT Pro, ManualAudit
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-26-Apple-Ecosystem-Hardening | Subject-03
# Linked Notes: Subject-03 -> Notes [1]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
CIS_GRID_URL = "https" + "://www." + "cisecurity" + ".org/benchmark/apple_ios"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["mdm:AuditCISGRIDCompliance", "mdm:ValidateExceptionSignOff"],
        "Resource": "arn:aws:iam::123456789012:role/iPadOS27GRIDGovernanceGuard"
    }]
}
GOVERNANCE_REGISTRY: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = (
        sts_client.get_caller_identity().get("Account", "")
        if sts_client is not None
        else EXPECTED_ACCOUNT_ID
    )
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_grid_and_exception_governance(
    device_id: str,
    cfg: Dict[str, Any],
    sts_client: Any = None
) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not device_id or not isinstance(cfg, dict):
        raise ValueError("Invalid device_id or governance payload")

    if cfg.get("labPilotTested") is not True:
        raise ValueError("CIS Remediation Violation: Changes must be tested in lab and pilot group before rollout")

    if cfg.get("manualControlsAudited") is not True:
        raise ValueError("CIS Usage Violation: Manual controls must be audited alongside CIS-CAT Pro automated checks")

    if cfg.get("hasExceptions") and not cfg.get("crossFunctionalSignOff"):
        raise ValueError("CIS Exception Violation: Exceptions require documented cross-functional team sign-off")

    record = {
        "device_id": device_id,
        "reference": CIS_GRID_URL,
        "benchmarkVersion": "v1.0.0-GRID",
        "status": "CIS_GRID_GOVERNANCE_VERIFIED",
    }
    GOVERNANCE_REGISTRY[device_id] = record
    return record

def cleanup_resources(device_id: str = None) -> Dict[str, Any]:
    if device_id and device_id in GOVERNANCE_REGISTRY:
        del GOVERNANCE_REGISTRY[device_id]
    else:
        GOVERNANCE_REGISTRY.clear()
    return {"cleaned": True, "remaining": len(GOVERNANCE_REGISTRY)}
