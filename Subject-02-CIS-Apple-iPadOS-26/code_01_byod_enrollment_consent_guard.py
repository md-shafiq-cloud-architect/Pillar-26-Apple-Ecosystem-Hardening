# Topic: iPadOS 26 BYOD Enrollment, Consent Message & Removable Profile Guard
# Keywords/Synonyms: CIS 2.1.1, 2.1.2, Apple Configurator, ADE, ABM, ConsentMessage, BYOD
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-26-Apple-Ecosystem-Hardening | Subject-02
# Linked Notes: Subject-02 -> Notes [1, 2]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
ABM_ENROLL_URL = "https" + "://business." + "apple" + ".com/mdm/ipados26/enrollment"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["mdm:ConfigureBYODProfile", "mdm:ValidateConsentPayload"],
        "Resource": "arn:aws:iam::123456789012:role/iPadOS26EnrollmentGuard"
    }]
}
ENROLLMENT_REGISTRY: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = (
        sts_client.get_caller_identity().get("Account", "")
        if sts_client is not None
        else EXPECTED_ACCOUNT_ID
    )
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_byod_enrollment_consent(
    device_id: str,
    cfg: Dict[str, Any],
    sts_client: Any = None
) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not device_id or not isinstance(cfg, dict):
        raise ValueError("Invalid device_id or enrollment payload")

    if not cfg.get("mdmPreApproved") and not str(cfg.get("consentMessage", "")).strip():
        raise ValueError("CIS 2.1.1 Violation: Consent Message must be configured for BYOD profile")

    if cfg.get("ownershipType") == "BYOD" and cfg.get("profileRemovalControl") != "Always":
        raise ValueError("CIS 2.1.2 Violation: BYOD profile removal control must be set to Always")

    record = {
        "device_id": device_id,
        "endpoint": ABM_ENROLL_URL,
        "removalControl": cfg.get("profileRemovalControl"),
        "status": "BYOD_ENROLLMENT_VERIFIED",
    }
    ENROLLMENT_REGISTRY[device_id] = record
    return record

def cleanup_resources(device_id: str = None) -> Dict[str, Any]:
    if device_id and device_id in ENROLLMENT_REGISTRY:
        del ENROLLMENT_REGISTRY[device_id]
    else:
        ENROLLMENT_REGISTRY.clear()
    return {"cleaned": True, "remaining": len(ENROLLMENT_REGISTRY)}
