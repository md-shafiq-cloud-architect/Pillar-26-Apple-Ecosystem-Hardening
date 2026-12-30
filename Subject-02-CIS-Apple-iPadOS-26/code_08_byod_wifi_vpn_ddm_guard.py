# Topic: iPadOS 26 Wi-Fi MAC Randomization, Per-App VPN & DDM Update Guard
# Keywords/Synonyms: CIS 2.5.1, 2.6.1, DisableAssociationMACRandomization, PerAppVPN, DDM
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-26-Apple-Ecosystem-Hardening | Subject-02
# Linked Notes: Subject-02 -> Notes [4]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
NETWORK_VPN_URL = "https" + "://developer." + "apple" + ".com/documentation/devicemanagement/vpn"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["mdm:ConfigureCorporateWiFi", "mdm:EnforcePerAppVPN", "mdm:EnforceDDM"],
        "Resource": "arn:aws:iam::123456789012:role/iPadOS26NetworkDDMGuard"
    }]
}
NETWORK_LOCKS: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = (
        sts_client.get_caller_identity().get("Account", "")
        if sts_client is not None
        else EXPECTED_ACCOUNT_ID
    )
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_wifi_vpn_and_ddm(
    device_id: str,
    cfg: Dict[str, Any],
    sts_client: Any = None
) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not device_id or not isinstance(cfg, dict):
        raise ValueError("Invalid device_id or Wi-Fi/VPN payload")

    if cfg.get("disableAssociationMACRandomization") is not True:
        raise ValueError("CIS 2.5.1 Violation: Disable Association MAC Randomization must be configured")

    if cfg.get("vpnConfigured") is not True or cfg.get("vpnType") not in ("PerAppVPN", "AlwaysOnVPN"):
        raise ValueError("CIS 2.6.1 Violation: Enterprise PerAppVPN or AlwaysOnVPN must be configured")

    if cfg.get("ddmSoftwareUpdateEnabled") is not True:
        raise ValueError("iPadOS 26 DDM Violation: Declarative Device Management updates must be active")

    record = {
        "device_id": device_id,
        "reference": NETWORK_VPN_URL,
        "vpnType": cfg["vpnType"],
        "status": "WIFI_VPN_DDM_VERIFIED",
    }
    NETWORK_LOCKS[device_id] = record
    return record

def cleanup_resources(device_id: str = None) -> Dict[str, Any]:
    if device_id and device_id in NETWORK_LOCKS:
        del NETWORK_LOCKS[device_id]
    else:
        NETWORK_LOCKS.clear()
    return {"cleaned": True, "remaining": len(NETWORK_LOCKS)}
