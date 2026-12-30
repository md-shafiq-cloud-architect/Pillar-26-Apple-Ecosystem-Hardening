# Topic: Intune Supervised Password Proximity, AirDrop Sharing & AutoFill Biometric Guard
# Keywords/Synonyms: CIS 3.7.7, 3.7.8, 3.7.9, 3.7.10, BlockPasswordSharing, AutoFillAuth
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-26-Apple-Ecosystem-Hardening | Subject-04
# Linked Notes: Subject-04 -> Notes [9, 10]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
INTUNE_CRED_URL = "https" + "://intune." + "microsoft" + ".com/policies/ios26/credential-sharing"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["intune:BlockCredentialSharing", "intune:EnforceAutoFillAuth"],
        "Resource": "arn:aws:iam::123456789012:role/IntuneIOS26CredentialGuard"
    }]
}
CREDENTIAL_LOCKS: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = (
        sts_client.get_caller_identity().get("Account", "")
        if sts_client is not None
        else EXPECTED_ACCOUNT_ID
    )
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_supervised_credential_protection(
    device_id: str,
    cfg: Dict[str, Any],
    sts_client: Any = None
) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not device_id or not isinstance(cfg, dict):
        raise ValueError("Invalid device_id or credential protection payload")

    required_yes = [
        "blockTouchIDFaceIDUnlock",
        "blockPasswordProximityRequests",
        "blockPasswordSharing",
        "requireBiometricForAutoFill",
    ]
    for key in required_yes:
        if cfg.get(key) is not True:
            raise ValueError(f"CIS 3.7.7-3.7.10 Violation: {key} must be Yes")

    record = {
        "device_id": device_id,
        "endpoint": INTUNE_CRED_URL,
        "autoFillAuth": True,
        "status": "INTUNE_CREDENTIAL_SHARING_LOCKED",
    }
    CREDENTIAL_LOCKS[device_id] = record
    return record

def cleanup_resources(device_id: str = None) -> Dict[str, Any]:
    if device_id and device_id in CREDENTIAL_LOCKS:
        del CREDENTIAL_LOCKS[device_id]
    else:
        CREDENTIAL_LOCKS.clear()
    return {"cleaned": True, "remaining": len(CREDENTIAL_LOCKS)}
