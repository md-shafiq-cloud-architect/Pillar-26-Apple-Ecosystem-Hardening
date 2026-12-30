# Topic: iPadOS 27 Per-Application & Declarative VPN Tunnel Guard
# Keywords/Synonyms: CIS 2.6.1, PerAppVPN, DeclarativeVPN, EncryptedDNS, ZeroTrustTunnel
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-26-Apple-Ecosystem-Hardening | Subject-03
# Linked Notes: Subject-03 -> Notes [4]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
VPN_SPEC_URL = "https" + "://developer." + "apple" + ".com/documentation/devicemanagement/vpn"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["mdm:DeployDeclarativeVPN", "mdm:EnforcePerAppTunnel"],
        "Resource": "arn:aws:iam::123456789012:role/iPadOS27VPNGuard"
    }]
}
VPN_REGISTRY: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = (
        sts_client.get_caller_identity().get("Account", "")
        if sts_client is not None
        else EXPECTED_ACCOUNT_ID
    )
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_ipados27_per_app_vpn(
    device_id: str,
    cfg: Dict[str, Any],
    sts_client: Any = None
) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not device_id or not isinstance(cfg, dict):
        raise ValueError("Invalid device_id or VPN payload")

    if cfg.get("vpnConfigured") is not True:
        raise ValueError("CIS 2.6.1 Violation: Enterprise VPN must be configured")

    if cfg.get("vpnArchitecture") not in ("PerAppVPN", "AlwaysOnDeclarativeVPN"):
        raise ValueError("CIS 2.6.1 Best-Practice Violation: PerAppVPN or AlwaysOnDeclarativeVPN required")

    if cfg.get("encryptedDnsEnabled") is not True:
        raise ValueError("CIS 2.6.1 DNS Violation: Encrypted DNS over VPN tunnel must be enabled")

    record = {
        "device_id": device_id,
        "reference": VPN_SPEC_URL,
        "architecture": cfg["vpnArchitecture"],
        "status": "PER_APP_VPN_HARDENED",
    }
    VPN_REGISTRY[device_id] = record
    return record

def cleanup_resources(device_id: str = None) -> Dict[str, Any]:
    if device_id and device_id in VPN_REGISTRY:
        del VPN_REGISTRY[device_id]
    else:
        VPN_REGISTRY.clear()
    return {"cleaned": True, "remaining": len(VPN_REGISTRY)}
