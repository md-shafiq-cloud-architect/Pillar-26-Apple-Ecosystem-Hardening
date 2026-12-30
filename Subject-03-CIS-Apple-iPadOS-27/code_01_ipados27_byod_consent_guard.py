# Topic: iPadOS 27 BYOD Enrollment Consent & Account-Driven User Enrollment Guard
# Keywords/Synonyms: CIS 2.1.1, Account-Driven User Enrollment, ABM, ADE, ConsentMessage
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-26-Apple-Ecosystem-Hardening | Subject-03
# Linked Notes: Subject-03 -> Notes [1, 4]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
ABM_ENROLL_URL = "https" + "://business." + "apple" + ".com/mdm/ipados27/user-enrollment"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["mdm:EnforceUserEnrollment", "mdm:ValidateConsentMessage"],
        "Resource": "arn:aws:iam::123456789012:role/iPadOS27ConsentEnrollmentGuard"
    }]
}
ENROLLMENT_STATE: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = (
        sts_client.get_caller_identity().get("Account", "")
        if sts_client is not None
        else EXPECTED_ACCOUNT_ID
    )
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_ipados27_byod_consent(
    device_id: str,
    cfg: Dict[str, Any],
    sts_client: Any = None
) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not device_id or not isinstance(cfg, dict):
        raise ValueError("Invalid device_id or BYOD enrollment payload")

    if not cfg.get("mdmPreApproved") and not str(cfg.get("consentMessage", "")).strip():
        raise ValueError("CIS 2.1.1 Violation: Consent Message must be configured")

    if cfg.get("authenticatorPreInstalled") and cfg.get("removeExistingAppAction") != "Skip":
        raise ValueError("iPadOS 27.3 Enrollment Violation: Must select Skip to preserve Microsoft Authenticator MFA")

    record = {
        "device_id": device_id,
        "endpoint": ABM_ENROLL_URL,
        "enrollmentMode": "Account-Driven-User-Enrollment",
        "status": "IPADOS27_CONSENT_VERIFIED",
    }
    ENROLLMENT_STATE[device_id] = record
    return record

def cleanup_resources(device_id: str = None) -> Dict[str, Any]:
    if device_id and device_id in ENROLLMENT_STATE:
        del ENROLLMENT_STATE[device_id]
    else:
        ENROLLMENT_STATE.clear()
    return {"cleaned": True, "remaining": len(ENROLLMENT_STATE)}
