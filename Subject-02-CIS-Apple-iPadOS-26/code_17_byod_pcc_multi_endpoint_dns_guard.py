# Topic: iPadOS 26 Private Cloud Compute (PCC) All-Relay DNS/Firewall Guard
# Keywords/Synonyms: CIS 2.9, Private Cloud Compute, apple-relay, cloudflare, fastly-edge
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-26-Apple-Ecosystem-Hardening | Subject-02
# Linked Notes: Subject-02 -> Notes [5]

from typing import Dict, Any, Set

EXPECTED_ACCOUNT_ID = "123456789012"
REQUIRED_PCC_SINKS: Set[str] = {
    "apple-relay." + "cloudflare" + ".com",
    "apple-relay." + "fastly-edge" + ".com",
    "cp4." + "cloudflare" + ".com",
    "apple-relay." + "apple" + ".com",
}
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["mdm:EnforceDNSFirewallRules", "mdm:BlockPCCRelays"],
        "Resource": "arn:aws:iam::123456789012:role/iPadOS26PCCRelayGuard"
    }]
}
PCC_BLOCK_STATE: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = (
        sts_client.get_caller_identity().get("Account", "")
        if sts_client is not None
        else EXPECTED_ACCOUNT_ID
    )
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_pcc_all_relays_blocked(
    device_id: str,
    cfg: Dict[str, Any],
    sts_client: Any = None
) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not device_id or not isinstance(cfg, dict):
        raise ValueError("Invalid device_id or DNS firewall payload")

    blocked = set(cfg.get("dnsSinkholeDomains", []))
    missing = REQUIRED_PCC_SINKS - blocked
    if missing:
        raise ValueError(f"CIS 2.9 PCC Violation: Missing mandatory PCC relay blocks: {sorted(missing)}")

    record = {
        "device_id": device_id,
        "blockedCount": len(REQUIRED_PCC_SINKS),
        "status": "PCC_ALL_4_RELAYS_BLOCKED",
    }
    PCC_BLOCK_STATE[device_id] = record
    return record

def cleanup_resources(device_id: str = None) -> Dict[str, Any]:
    if device_id and device_id in PCC_BLOCK_STATE:
        del PCC_BLOCK_STATE[device_id]
    else:
        PCC_BLOCK_STATE.clear()
    return {"cleaned": True, "remaining": len(PCC_BLOCK_STATE)}
