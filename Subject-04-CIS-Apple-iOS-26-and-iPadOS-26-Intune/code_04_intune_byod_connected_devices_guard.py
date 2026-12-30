# Topic: Intune iOS/iPadOS 26 BYOD Apple Watch & AirPlay Pairing Guard
# Keywords/Synonyms: CIS 2.4.1, 2.4.2, 2.4.3, WatchWristDetection, AirPlayPairingPassword
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-26-Apple-Ecosystem-Hardening | Subject-04
# Linked Notes: Subject-04 -> Notes [3]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
INTUNE_CONN_URL = "https" + "://intune." + "microsoft" + ".com/policies/ios26/connected-devices"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["intune:EnforceConnectedDevicesPolicy"],
        "Resource": "arn:aws:iam::123456789012:role/IntuneIOS26ConnectedDevicesGuard"
    }]
}
CONN_DEVICE_LOCKS: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = (
        sts_client.get_caller_identity().get("Account", "")
        if sts_client is not None
        else EXPECTED_ACCOUNT_ID
    )
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_byod_connected_devices(
    device_id: str,
    cfg: Dict[str, Any],
    sts_client: Any = None
) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not device_id or not isinstance(cfg, dict):
        raise ValueError("Invalid device_id or connected devices payload")

    if cfg.get("forceAppleWatchWristDetection") is not True:
        raise ValueError("CIS 2.4.1 Violation: Force Apple Watch wrist detection must be Yes")

    if cfg.get("requireAirPlayOutgoingPairingPassword") is not True:
        raise ValueError("CIS 2.4.2 Violation: Require AirPlay outgoing requests pairing password must be Yes")

    if cfg.get("blockAppleWatchAutoUnlock") is not True:
        raise ValueError("CIS 2.4.3 Violation: Block Apple Watch auto unlock must be Yes")

    record = {
        "device_id": device_id,
        "endpoint": INTUNE_CONN_URL,
        "watchWristDetection": True,
        "status": "INTUNE_CONNECTED_DEVICES_HARDENED",
    }
    CONN_DEVICE_LOCKS[device_id] = record
    return record

def cleanup_resources(device_id: str = None) -> Dict[str, Any]:
    if device_id and device_id in CONN_DEVICE_LOCKS:
        del CONN_DEVICE_LOCKS[device_id]
    else:
        CONN_DEVICE_LOCKS.clear()
    return {"cleaned": True, "remaining": len(CONN_DEVICE_LOCKS)}
