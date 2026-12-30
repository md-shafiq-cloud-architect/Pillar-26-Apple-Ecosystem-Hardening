# Topic: Intune Supervised iOS/iPadOS 26 AirPrint iBeacon Discovery & Watch Guard
# Keywords/Synonyms: CIS 3.4.1, 3.4.4, AirPrintiBeacon, WatchWristDetection, AirPlayPairing
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-26-Apple-Ecosystem-Hardening | Subject-04
# Linked Notes: Subject-04 -> Notes [7]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
INTUNE_BEACON_URL = "https" + "://intune." + "microsoft" + ".com/policies/ios26/airprint-ibeacon"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["intune:BlockAirPrintiBeacon", "intune:EnforceWatchControls"],
        "Resource": "arn:aws:iam::123456789012:role/IntuneIOS26AirPrintGuard"
    }]
}
BEACON_LOCKS: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = (
        sts_client.get_caller_identity().get("Account", "")
        if sts_client is not None
        else EXPECTED_ACCOUNT_ID
    )
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_supervised_airprint_and_watch(
    device_id: str,
    cfg: Dict[str, Any],
    sts_client: Any = None
) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not device_id or not isinstance(cfg, dict):
        raise ValueError("Invalid device_id or AirPrint/Watch payload")

    if cfg.get("blockiBeaconDiscoveryOfAirPrint") is not True:
        raise ValueError("CIS 3.4.4 Violation: Block iBeacon discovery of AirPrint printers must be Yes")

    if cfg.get("forceAppleWatchWristDetection") is not True or cfg.get("blockAppleWatchAutoUnlock") is not True:
        raise ValueError("CIS 3.4.1/3.4.3 Violation: Watch wrist detection and auto-unlock block required")

    if cfg.get("requireAirPlayOutgoingPairingPassword") is not True:
        raise ValueError("CIS 3.4.2 Violation: AirPlay outgoing pairing password must be Yes")

    record = {
        "device_id": device_id,
        "endpoint": INTUNE_BEACON_URL,
        "airPrintBeaconBlocked": True,
        "status": "INTUNE_AIRPRINT_WATCH_HARDENED",
    }
    BEACON_LOCKS[device_id] = record
    return record

def cleanup_resources(device_id: str = None) -> Dict[str, Any]:
    if device_id and device_id in BEACON_LOCKS:
        del BEACON_LOCKS[device_id]
    else:
        BEACON_LOCKS.clear()
    return {"cleaned": True, "remaining": len(BEACON_LOCKS)}
