# Topic: iPadOS 27 Safari Fraud Warning & HEIST Cookie Mitigation Guard
# Keywords/Synonyms: CIS 2.2.2.1, 2.2.2.2, ForceFraudWarning, AcceptCookies, HEIST, WebKit
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-26-Apple-Ecosystem-Hardening | Subject-03
# Linked Notes: Subject-03 -> Notes [1, 3]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
SAFARI_SEC_URL = "https" + "://support." + "apple" + ".com/guide/deployment/safari-settings"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["mdm:EnforceSafariWebProtection"],
        "Resource": "arn:aws:iam::123456789012:role/iPadOS27SafariGuard"
    }]
}
SAFARI_STATE: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = (
        sts_client.get_caller_identity().get("Account", "")
        if sts_client is not None
        else EXPECTED_ACCOUNT_ID
    )
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_safari_fraud_and_cookies(
    device_id: str,
    cfg: Dict[str, Any],
    sts_client: Any = None
) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not device_id or not isinstance(cfg, dict):
        raise ValueError("Invalid device_id or Safari payload")

    if cfg.get("forceFraudWarning") is not True:
        raise ValueError("CIS 2.2.2.1 Violation: Safari Force fraud warning must be True")

    if cfg.get("acceptCookiesPolicy") not in ("FromWebsitesIVisit", "FromCurrentWebsiteOnly"):
        raise ValueError("CIS 2.2.2.2 Violation: Cookies must be restricted to visited or current site only")

    record = {
        "device_id": device_id,
        "reference": SAFARI_SEC_URL,
        "cookieMode": cfg["acceptCookiesPolicy"],
        "status": "SAFARI_FRAUD_COOKIES_HARDENED",
    }
    SAFARI_STATE[device_id] = record
    return record

def cleanup_resources(device_id: str = None) -> Dict[str, Any]:
    if device_id and device_id in SAFARI_STATE:
        del SAFARI_STATE[device_id]
    else:
        SAFARI_STATE.clear()
    return {"cleaned": True, "remaining": len(SAFARI_STATE)}
