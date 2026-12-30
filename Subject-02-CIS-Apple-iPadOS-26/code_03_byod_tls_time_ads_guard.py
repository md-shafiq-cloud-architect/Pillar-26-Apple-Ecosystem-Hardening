# Topic: iPadOS 26 Untrusted TLS Certificates, Automatic Time & Ad Tracking Guard
# Keywords/Synonyms: CIS 2.2.1.4, 2.2.1.5, 2.2.1.6, allowUntrustedTLSPrompt, forceAutomaticDateAndTime
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-26-Apple-Ecosystem-Hardening | Subject-02
# Linked Notes: Subject-02 -> Notes [2]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
TLS_POLICY_URL = "https" + "://support." + "apple" + ".com/guide/security/tls-security"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["mdm:EnforceTLSTrust", "mdm:EnforceNetworkTime"],
        "Resource": "arn:aws:iam::123456789012:role/iPadOS26TLSTimeAdsGuard"
    }]
}
TLS_TIME_STATE: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = (
        sts_client.get_caller_identity().get("Account", "")
        if sts_client is not None
        else EXPECTED_ACCOUNT_ID
    )
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_tls_time_and_ads(
    device_id: str,
    cfg: Dict[str, Any],
    sts_client: Any = None
) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not device_id or not isinstance(cfg, dict):
        raise ValueError("Invalid device_id or TLS/time payload")

    if cfg.get("allowApplePersonalizedAdvertising") is not False:
        raise ValueError("CIS 2.2.1.4 Violation: Personalized ads delivered by Apple must be False")

    if cfg.get("allowUntrustedTLSPrompt") is not False:
        raise ValueError("CIS 2.2.1.5 Violation: Accepting untrusted TLS certificates must be False")

    if cfg.get("forceAutomaticDateAndTime") is not True:
        raise ValueError("CIS 2.2.1.6 Violation: Force automatic date and time must be True")

    record = {
        "device_id": device_id,
        "reference": TLS_POLICY_URL,
        "untrustedTLSAllowed": False,
        "status": "TLS_TIME_ADS_HARDENED",
    }
    TLS_TIME_STATE[device_id] = record
    return record

def cleanup_resources(device_id: str = None) -> Dict[str, Any]:
    if device_id and device_id in TLS_TIME_STATE:
        del TLS_TIME_STATE[device_id]
    else:
        TLS_TIME_STATE.clear()
    return {"cleaned": True, "remaining": len(TLS_TIME_STATE)}
