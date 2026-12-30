# Topic: iPadOS 26 Network Extension URL Filtering API Guard
# Keywords/Synonyms: iPadOS 26 URL Filtering API, NetworkExtension, WebProtection, PrivacyFilter
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-26-Apple-Ecosystem-Hardening | Subject-02
# Linked Notes: Subject-02 -> Notes [2]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
NETEXT_URL = "https" + "://developer." + "apple" + ".com/documentation/networkextension/url-filtering"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["mdm:ConfigureURLFilteringExtension"],
        "Resource": "arn:aws:iam::123456789012:role/iPadOS26URLFilterGuard"
    }]
}
URL_FILTER_STATE: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = (
        sts_client.get_caller_identity().get("Account", "")
        if sts_client is not None
        else EXPECTED_ACCOUNT_ID
    )
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_url_filtering_api(
    device_id: str,
    cfg: Dict[str, Any],
    sts_client: Any = None
) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not device_id or not isinstance(cfg, dict):
        raise ValueError("Invalid device_id or URL filtering payload")

    if cfg.get("urlFilteringExtensionEnabled") is not True:
        raise ValueError("iPadOS 26 Violation: Network Extension URL Filtering API must be enabled")

    if cfg.get("pirPrivateRelayInspection") is not True:
        raise ValueError("iPadOS 26 Privacy Violation: Oblivious/PIR URL lookup must be active")

    if not str(cfg.get("filterProviderBundleID", "")).strip():
        raise ValueError("iPadOS 26 Violation: Filter provider bundle identifier is required")

    record = {
        "device_id": device_id,
        "reference": NETEXT_URL,
        "provider": cfg["filterProviderBundleID"],
        "status": "URL_FILTERING_API_ACTIVE",
    }
    URL_FILTER_STATE[device_id] = record
    return record

def cleanup_resources(device_id: str = None) -> Dict[str, Any]:
    if device_id and device_id in URL_FILTER_STATE:
        del URL_FILTER_STATE[device_id]
    else:
        URL_FILTER_STATE.clear()
    return {"cleaned": True, "remaining": len(URL_FILTER_STATE)}
