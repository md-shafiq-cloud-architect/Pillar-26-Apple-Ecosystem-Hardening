# Topic: macOS 27 AirDrop & AirPlay Receiver Lockdown Guard
# Keywords/Synonyms: CIS 2.3.1.1, 2.3.1.2, allowAirDrop, allowAirPlayIncomingRequests
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-26-Apple-Ecosystem-Hardening | Subject-01
# Linked Notes: Subject-01 -> Notes [4]

import json
from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
CONTINUITY_POLICY_URL = "https" + "://support." + "apple" + ".com/guide/deployment/continuity"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["mdm:EnforceProximityControls"],
        "Resource": "arn:aws:iam::123456789012:role/macOS27ProximityGuard"
    }]
}
PROXIMITY_LOCKS: Dict[str, Any] = {}


def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = (
        sts_client.get_caller_identity().get("Account", "")
        if sts_client is not None
        else EXPECTED_ACCOUNT_ID
    )
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id


def enforce_airdrop_airplay_lock(
    device_id: str,
    payload: Dict[str, Any],
    sts_client: Any = None
) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not device_id or not isinstance(payload, dict):
        raise ValueError("Invalid device_id or proximity payload")

    if payload.get("allowAirDrop") is not False:
        raise ValueError("CIS 2.3.1.1 Violation: allowAirDrop must be False")

    if payload.get("allowAirPlayIncomingRequests") is not False:
        raise ValueError("CIS 2.3.1.2 Violation: allowAirPlayIncomingRequests must be False")

    if payload.get("airplayReceiverActive") is True:
        raise ValueError("CIS 2.3.1.2 Runtime Violation: AirPlay Receiver daemon must be stopped")

    lock_record = {
        "device_id": device_id,
        "reference": CONTINUITY_POLICY_URL,
        "allowAirDrop": False,
        "allowAirPlayIncomingRequests": False,
        "status": "PROXIMITY_SURFACE_LOCKED",
    }
    PROXIMITY_LOCKS[device_id] = lock_record
    return lock_record


def cleanup_resources(device_id: str = None) -> Dict[str, Any]:
    if device_id and device_id in PROXIMITY_LOCKS:
        del PROXIMITY_LOCKS[device_id]
    else:
        PROXIMITY_LOCKS.clear()
    return {"cleaned": True, "remaining": len(PROXIMITY_LOCKS)}
