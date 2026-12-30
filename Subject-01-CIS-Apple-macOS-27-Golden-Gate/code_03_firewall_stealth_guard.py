# Topic: macOS 27 Application Layer Firewall (ALF) & Stealth Mode Guard
# Keywords/Synonyms: CIS 2.2.1, 2.2.2, socketfilterfw, EnableFirewall, EnableStealthMode
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-26-Apple-Ecosystem-Hardening | Subject-01
# Linked Notes: Subject-01 -> Notes [4]

import json
from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
FIREWALL_SCHEMA_URL = "https" + "://developer." + "apple" + ".com/documentation/firewall"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["mdm:EnforceFirewallPayload", "mdm:ReadSocketFilterState"],
        "Resource": "arn:aws:iam::123456789012:role/macOS27FirewallGuard"
    }]
}
FIREWALL_REGISTRY: Dict[str, Any] = {}


def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = (
        sts_client.get_caller_identity().get("Account", "")
        if sts_client is not None
        else EXPECTED_ACCOUNT_ID
    )
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id


def enforce_firewall_stealth(
    device_id: str,
    fw_config: Dict[str, Any],
    sts_client: Any = None
) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not device_id or not isinstance(fw_config, dict):
        raise ValueError("Invalid device_id or firewall payload")

    global_state = fw_config.get("globalState", 0)
    if fw_config.get("EnableFirewall") is not True or global_state not in (1, 2):
        raise ValueError("CIS 2.2.1 Violation: Application Layer Firewall must be enabled (1 or 2)")

    if fw_config.get("EnableStealthMode") is not True:
        raise ValueError("CIS 2.2.2 Violation: Firewall Stealth Mode must be enabled")

    for rule in fw_config.get("inboundRules", []):
        if rule.get("cidr") == "0.0.0.0/0" and rule.get("action") == "allow":
            raise ValueError("Zero-Trust Violation: Unauthenticated 0.0.0.0/0 inbound rule blocked")

    state = {
        "device_id": device_id,
        "schema": FIREWALL_SCHEMA_URL,
        "globalState": global_state,
        "stealth": True,
        "status": "ALF_STEALTH_ACTIVE",
    }
    FIREWALL_REGISTRY[device_id] = state
    return state


def cleanup_resources(device_id: str = None) -> Dict[str, Any]:
    if device_id and device_id in FIREWALL_REGISTRY:
        del FIREWALL_REGISTRY[device_id]
    else:
        FIREWALL_REGISTRY.clear()
    return {"cleaned": True, "remaining": len(FIREWALL_REGISTRY)}
