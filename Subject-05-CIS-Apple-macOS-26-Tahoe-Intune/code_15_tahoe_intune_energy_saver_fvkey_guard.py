# Topic: Intune macOS 26 Tahoe Sleep Timers, Wake-on-LAN & Destroy FV Key On Standby Guard
# Keywords/Synonyms: CIS 2.11.1.1, 2.11.1.5, EnergySaver, DestroyFVKeyOnStandby, WakeOnLAN
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-26-Apple-Ecosystem-Hardening | Subject-05
# Linked Notes: Subject-05 -> Notes [10, 11]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
INTUNE_POWER_URL = "https" + "://intune." + "microsoft" + ".com/policies/macos26/energy-saver"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["intune:EnforceMacEnergySaver", "intune:PurgeFVKeyOnStandby"],
        "Resource": "arn:aws:iam::123456789012:role/IntuneTahoeEnergySaverGuard"
    }]
}
POWER_STATE: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = (
        sts_client.get_caller_identity().get("Account", "")
        if sts_client is not None
        else EXPECTED_ACCOUNT_ID
    )
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_tahoe_energy_saver_and_fvkey(
    device_id: str,
    cfg: Dict[str, Any],
    sts_client: Any = None
) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not device_id or not isinstance(cfg, dict):
        raise ValueError("Invalid device_id or energy saver payload")

    disp = cfg.get("displaySleepTimer", 0)
    sys_slp = cfg.get("systemSleepTimer", 0)
    if not (1 <= disp <= 10) or not (1 <= sys_slp <= 15):
        raise ValueError("CIS 2.11.1.1-2.11.1.2 Violation: Display sleep 1-10m and System sleep 1-15m required")

    if cfg.get("wakeOnLAN") is not False or cfg.get("wakeOnModemRing") is not False:
        raise ValueError("CIS 2.11.1.3-2.11.1.4 Violation: Wake on LAN and Wake on Modem Ring must be False")

    if cfg.get("destroyFVKeyOnStandby") is not True:
        raise ValueError("CIS 2.11.1.5 Violation: Destroy FV Key On Standby must be True")

    record = {
        "device_id": device_id,
        "endpoint": INTUNE_POWER_URL,
        "fvKeyPurgedOnStandby": True,
        "status": "TAHOE_ENERGY_FVKEY_HARDENED",
    }
    POWER_STATE[device_id] = record
    return record

def cleanup_resources(device_id: str = None) -> Dict[str, Any]:
    if device_id and device_id in POWER_STATE:
        del POWER_STATE[device_id]
    else:
        POWER_STATE.clear()
    return {"cleaned": True, "remaining": len(POWER_STATE)}
