# Topic: iPadOS 26 Safari Anti-Phishing, Cookie Policy & Managed Web Domains Guard
# Keywords/Synonyms: CIS 2.2.2.1, 2.2.2.2, 2.3.1, safariForceFraudWarning, safariAcceptCookies
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-26-Apple-Ecosystem-Hardening | Subject-02
# Linked Notes: Subject-02 -> Notes [2, 3]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
SAFARI_MDM_URL = "https" + "://developer." + "apple" + ".com/documentation/devicemanagement/domains"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["mdm:EnforceSafariSecurity", "mdm:ConfigureManagedWebDomains"],
        "Resource": "arn:aws:iam::123456789012:role/iPadOS26SafariDomainsGuard"
    }]
}
SAFARI_REGISTRY: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = (
        sts_client.get_caller_identity().get("Account", "")
        if sts_client is not None
        else EXPECTED_ACCOUNT_ID
    )
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_safari_and_managed_domains(
    device_id: str,
    cfg: Dict[str, Any],
    sts_client: Any = None
) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not device_id or not isinstance(cfg, dict):
        raise ValueError("Invalid device_id or Safari/Domains payload")

    if cfg.get("safariForceFraudWarning") is not True:
        raise ValueError("CIS 2.2.2.1 Violation: Safari fraud warning must be True")

    if cfg.get("safariAcceptCookies") not in (1, 1.5):
        raise ValueError("CIS 2.2.2.2 Violation: Cookies must be restricted to visited or current website")

    domains = cfg.get("managedSafariWebDomains", [])
    if not isinstance(domains, list) or len(domains) == 0:
        raise ValueError("CIS 2.3.1 Violation: Managed Safari Web Domains must be configured")

    record = {
        "device_id": device_id,
        "reference": SAFARI_MDM_URL,
        "managedDomainsCount": len(domains),
        "status": "SAFARI_DOMAINS_HARDENED",
    }
    SAFARI_REGISTRY[device_id] = record
    return record

def cleanup_resources(device_id: str = None) -> Dict[str, Any]:
    if device_id and device_id in SAFARI_REGISTRY:
        del SAFARI_REGISTRY[device_id]
    else:
        SAFARI_REGISTRY.clear()
    return {"cleaned": True, "remaining": len(SAFARI_REGISTRY)}
