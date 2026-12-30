# Topic: Intune Supervised Activation Lock, Auto Time, VPN Creation & Enforce Routes Guard
# Keywords/Synonyms: CIS 3.5.10, 3.5.11, 3.5.12, ActivationLock, BlockVPNCreation, EnforceRoutes
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-26-Apple-Ecosystem-Hardening | Subject-04
# Linked Notes: Subject-04 -> Notes [8]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
INTUNE_VPN_URL = "https" + "://intune." + "microsoft" + ".com/policies/ios26/vpn-enforce-routes"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["intune:EnforceActivationLock", "intune:EnforceVPNRoutes"],
        "Resource": "arn:aws:iam::123456789012:role/IntuneIOS26ActivationVPNGuard"
    }]
}
VPN_ROUTE_STATE: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = (
        sts_client.get_caller_identity().get("Account", "")
        if sts_client is not None
        else EXPECTED_ACCOUNT_ID
    )
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_activation_lock_and_vpn_routes(
    device_id: str,
    cfg: Dict[str, Any],
    sts_client: Any = None
) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not device_id or not isinstance(cfg, dict):
        raise ValueError("Invalid device_id or activation/VPN payload")

    if cfg.get("allowActivationLock") is not True or cfg.get("forceAutomaticDateAndTime") is not True:
        raise ValueError("CIS 3.5.10-3.5.11 Violation: Activation Lock and automatic time must be Yes")

    if cfg.get("blockVPNCreation") is not True:
        raise ValueError("CIS 3.5.12 Violation: Block VPN creation must be Yes")

    if cfg.get("vpnEnforceRoutesEnabled") is not True or cfg.get("includeAllNetworks") is not True:
        raise ValueError("Dec 2026 Intune Violation: Apple VPN Enforce Routes and Include all networks required")

    record = {
        "device_id": device_id,
        "endpoint": INTUNE_VPN_URL,
        "enforceRoutes": True,
        "status": "INTUNE_ACTIVATION_VPN_HARDENED",
    }
    VPN_ROUTE_STATE[device_id] = record
    return record

def cleanup_resources(device_id: str = None) -> Dict[str, Any]:
    if device_id and device_id in VPN_ROUTE_STATE:
        del VPN_ROUTE_STATE[device_id]
    else:
        VPN_ROUTE_STATE.clear()
    return {"cleaned": True, "remaining": len(VPN_ROUTE_STATE)}
