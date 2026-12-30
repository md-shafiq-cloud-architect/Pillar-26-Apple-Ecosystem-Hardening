# Topic: macOS 27 Hot Corners, Continuity, Spotlight & Power Sleep Guard
# Keywords/Synonyms: CIS 2.7.1, 2.7.2, 2.8.1, 2.9.1, 2.10.1, 2.10.2, pmset, womp, HotCorners
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-26-Apple-Ecosystem-Hardening | Subject-01
# Linked Notes: Subject-01 -> Notes [10, 11]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
ENERGY_POLICY_URL = "https" + "://support." + "apple" + ".com/guide/mac-help/energy-saver"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["mdm:EnforceDockAndPower", "mdm:DisableWakeOnLAN"],
        "Resource": "arn:aws:iam::123456789012:role/macOS27DockPowerGuard"
    }]
}
POWER_DOCK_STATE: Dict[str, Any] = {}


def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = (
        sts_client.get_caller_identity().get("Account", "")
        if sts_client is not None
        else EXPECTED_ACCOUNT_ID
    )
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id


def enforce_hotcorners_and_power(
    device_id: str,
    cfg: Dict[str, Any],
    sts_client: Any = None
) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not device_id or not isinstance(cfg, dict):
        raise ValueError("Invalid device_id or dock/power payload")

    for corner in ("wvous-bl-corner", "wvous-tl-corner", "wvous-tr-corner", "wvous-br-corner"):
        if cfg.get(corner) == 6:
            raise ValueError(f"CIS 2.7.1 Violation: {corner} set to Disable Screen Saver (6)")

    if cfg.get("SearchQueriesDataSharingStatus") != 2:
        raise ValueError("CIS 2.9.1 Violation: Spotlight search sharing must equal 2")

    if cfg.get("sleepMinutes", 99) > 15 or cfg.get("displaySleepMinutes", 99) > 10:
        raise ValueError("CIS 2.10.1 Violation: Sleep must be <=15m and Display Sleep <=10m")

    if cfg.get("womp", 1) != 0:
        raise ValueError("CIS 2.10.2 Violation: Wake for network access (womp) must be 0")

    record = {
        "device_id": device_id,
        "reference": ENERGY_POLICY_URL,
        "womp": 0,
        "status": "DOCK_POWER_HARDENED",
    }
    POWER_DOCK_STATE[device_id] = record
    return record


def cleanup_resources(device_id: str = None) -> Dict[str, Any]:
    if device_id and device_id in POWER_DOCK_STATE:
        del POWER_DOCK_STATE[device_id]
    else:
        POWER_DOCK_STATE.clear()
    return {"cleaned": True, "remaining": len(POWER_DOCK_STATE)}
