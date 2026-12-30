# Topic: Intune macOS 26 Tahoe Firewall, Stealth Mode & Content Caching Guard
# Keywords/Synonyms: CIS 2.6.1.1, 2.6.2.1, 2.6.2.2, EnableFirewall, EnableStealthMode, AssetCache
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-26-Apple-Ecosystem-Hardening | Subject-05
# Linked Notes: Subject-05 -> Notes [3]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
INTUNE_NET_URL = "https" + "://intune." + "microsoft" + ".com/policies/macos26/networking-firewall"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["intune:EnforceMacFirewall", "intune:DisableContentCachingAuto"],
        "Resource": "arn:aws:iam::123456789012:role/IntuneTahoeFirewallGuard"
    }]
}
NET_FW_STATE: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = (
        sts_client.get_caller_identity().get("Account", "")
        if sts_client is not None
        else EXPECTED_ACCOUNT_ID
    )
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_tahoe_firewall_and_caching(
    device_id: str,
    cfg: Dict[str, Any],
    sts_client: Any = None
) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not device_id or not isinstance(cfg, dict):
        raise ValueError("Invalid device_id or networking payload")

    if cfg.get("contentCachingAutoActivation") is not False:
        raise ValueError("CIS 2.6.1.1 Violation: Content Caching Auto Activation must be False")

    if cfg.get("enableStealthMode") is not True or cfg.get("enableFirewall") is not True:
        raise ValueError("CIS 2.6.2.1-2.6.2.2 Violation: Firewall and Stealth Mode must both be True")

    record = {
        "device_id": device_id,
        "endpoint": INTUNE_NET_URL,
        "stealthMode": True,
        "status": "TAHOE_FIREWALL_STEALTH_LOCKED",
    }
    NET_FW_STATE[device_id] = record
    return record

def cleanup_resources(device_id: str = None) -> Dict[str, Any]:
    if device_id and device_id in NET_FW_STATE:
        del NET_FW_STATE[device_id]
    else:
        NET_FW_STATE.clear()
    return {"cleaned": True, "remaining": len(NET_FW_STATE)}
