# Topic: Intune macOS 26 Tahoe Password AutoFill, Telemetry, Ads & Proximity Guard
# Keywords/Synonyms: CIS 2.8.23, 2.8.27, 2.8.29, 2.8.30, 2.8.32, PasswordAutoFill, DiagnosticSubmission
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-26-Apple-Ecosystem-Hardening | Subject-05
# Linked Notes: Subject-05 -> Notes [6, 7]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
INTUNE_PRIV_URL = "https" + "://intune." + "microsoft" + ".com/policies/macos26/privacy-autofill"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["intune:BlockAutoFillAndTelemetry"],
        "Resource": "arn:aws:iam::123456789012:role/IntuneTahoePrivacyAutoFillGuard"
    }]
}
PRIV_AUTOFILL_LOCKS: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = (
        sts_client.get_caller_identity().get("Account", "")
        if sts_client is not None
        else EXPECTED_ACCOUNT_ID
    )
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_tahoe_autofill_and_telemetry_lock(
    device_id: str,
    cfg: Dict[str, Any],
    sts_client: Any = None
) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not device_id or not isinstance(cfg, dict):
        raise ValueError("Invalid device_id or privacy/autofill payload")

    false_keys = [
        "allowPasswordAutoFill",
        "allowApplePersonalizedAdvertising",
        "allowDiagnosticSubmission",
        "allowPasswordProximityRequests",
    ]
    for key in false_keys:
        if cfg.get(key) is not False:
            raise ValueError(f"CIS 2.8 Privacy Violation: {key} must be False")

    if not isinstance(cfg.get("allowFingerprintForUnlock"), bool):
        raise ValueError("CIS 2.8.29 Violation: Allow Fingerprint For Unlock must be explicitly True or False")

    record = {
        "device_id": device_id,
        "endpoint": INTUNE_PRIV_URL,
        "touchIdConfigured": cfg["allowFingerprintForUnlock"],
        "status": "TAHOE_AUTOFILL_TELEMETRY_LOCKED",
    }
    PRIV_AUTOFILL_LOCKS[device_id] = record
    return record

def cleanup_resources(device_id: str = None) -> Dict[str, Any]:
    if device_id and device_id in PRIV_AUTOFILL_LOCKS:
        del PRIV_AUTOFILL_LOCKS[device_id]
    else:
        PRIV_AUTOFILL_LOCKS.clear()
    return {"cleaned": True, "remaining": len(PRIV_AUTOFILL_LOCKS)}
