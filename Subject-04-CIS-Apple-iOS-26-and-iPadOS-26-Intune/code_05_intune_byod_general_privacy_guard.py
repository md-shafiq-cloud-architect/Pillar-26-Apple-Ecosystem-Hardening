# Topic: Intune iOS/iPadOS 26 BYOD Screenshots, Untrusted TLS & Enterprise Apps Guard
# Keywords/Synonyms: CIS 2.5.1, 2.5.6, BlockScreenshots, UntrustedTLS, EnterpriseAppAuthors
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-26-Apple-Ecosystem-Hardening | Subject-04
# Linked Notes: Subject-04 -> Notes [3, 4]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
INTUNE_GEN_URL = "https" + "://intune." + "microsoft" + ".com/policies/ios26/general-hardening"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["intune:EnforceGeneralPrivacyControls"],
        "Resource": "arn:aws:iam::123456789012:role/IntuneIOS26GeneralPrivacyGuard"
    }]
}
GENERAL_LOCKS: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = (
        sts_client.get_caller_identity().get("Account", "")
        if sts_client is not None
        else EXPECTED_ACCOUNT_ID
    )
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_byod_general_privacy(
    device_id: str,
    cfg: Dict[str, Any],
    sts_client: Any = None
) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not device_id or not isinstance(cfg, dict):
        raise ValueError("Invalid device_id or general privacy payload")

    required_yes = [
        "blockDiagnosticsToApple",
        "blockScreenshotsAndRecording",
        "blockUntrustedTLSCertificates",
        "forceLimitedAdTracking",
        "blockTrustingNewEnterpriseApps",
        "limitApplePersonalizedAds",
    ]
    for key in required_yes:
        if cfg.get(key) is not True:
            raise ValueError(f"CIS 2.5 Violation: {key} must be Yes")

    record = {
        "device_id": device_id,
        "endpoint": INTUNE_GEN_URL,
        "screenshotsBlocked": True,
        "status": "INTUNE_GENERAL_PRIVACY_LOCKED",
    }
    GENERAL_LOCKS[device_id] = record
    return record

def cleanup_resources(device_id: str = None) -> Dict[str, Any]:
    if device_id and device_id in GENERAL_LOCKS:
        del GENERAL_LOCKS[device_id]
    else:
        GENERAL_LOCKS.clear()
    return {"cleaned": True, "remaining": len(GENERAL_LOCKS)}
