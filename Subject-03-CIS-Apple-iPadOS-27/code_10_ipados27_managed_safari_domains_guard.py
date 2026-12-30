# Topic: iPadOS 27 Managed Safari Web Domains & Consolidated Privacy Prompt Guard
# Keywords/Synonyms: CIS 2.3.1, ManagedSafariWebDomains, ConsolidatedPrivacyPrompt, URLPatterns
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-26-Apple-Ecosystem-Hardening | Subject-03
# Linked Notes: Subject-03 -> Notes [2, 3]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
DOMAINS_URL = "https" + "://developer." + "apple" + ".com/documentation/devicemanagement/domains"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["mdm:ConfigureManagedDomains", "mdm:EnforcePrivacyConsentPrompt"],
        "Resource": "arn:aws:iam::123456789012:role/iPadOS27DomainsPrivacyGuard"
    }]
}
DOMAINS_REGISTRY: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = (
        sts_client.get_caller_identity().get("Account", "")
        if sts_client is not None
        else EXPECTED_ACCOUNT_ID
    )
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_managed_safari_domains(
    device_id: str,
    cfg: Dict[str, Any],
    sts_client: Any = None
) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not device_id or not isinstance(cfg, dict):
        raise ValueError("Invalid device_id or Domains payload")

    patterns = cfg.get("managedSafariWebDomains", [])
    if not isinstance(patterns, list) or len(patterns) == 0:
        raise ValueError("CIS 2.3.1 Violation: Managed Safari Web Domains URL patterns must be configured")

    if cfg.get("consolidatedPrivacyConsentConfigured") is not True:
        raise ValueError("iPadOS 27.2 Privacy Violation: Consolidated Privacy Consent Prompt must be configured")

    record = {
        "device_id": device_id,
        "reference": DOMAINS_URL,
        "domainPatterns": patterns,
        "status": "MANAGED_DOMAINS_VERIFIED",
    }
    DOMAINS_REGISTRY[device_id] = record
    return record

def cleanup_resources(device_id: str = None) -> Dict[str, Any]:
    if device_id and device_id in DOMAINS_REGISTRY:
        del DOMAINS_REGISTRY[device_id]
    else:
        DOMAINS_REGISTRY.clear()
    return {"cleaned": True, "remaining": len(DOMAINS_REGISTRY)}
