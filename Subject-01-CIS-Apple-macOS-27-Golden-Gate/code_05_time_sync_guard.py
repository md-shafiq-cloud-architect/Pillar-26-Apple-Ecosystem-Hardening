# Topic: macOS 27 Network Time Protocol (NTP) & timed Daemon Guard
# Keywords/Synonyms: CIS 2.3.2.1, 2.3.2.2, systemsetup, timed, sntp, Kerberos Clock Drift
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-26-Apple-Ecosystem-Hardening | Subject-01
# Linked Notes: Subject-01 -> Notes [5]

import json
from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
DEFAULT_NTP_HOST = "time." + "apple" + ".com"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["mdm:EnforceNetworkTime", "mdm:InspectTimedDaemon"],
        "Resource": "arn:aws:iam::123456789012:role/macOS27TimeSyncGuard"
    }]
}
TIME_SYNC_STATE: Dict[str, Any] = {}


def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = (
        sts_client.get_caller_identity().get("Account", "")
        if sts_client is not None
        else EXPECTED_ACCOUNT_ID
    )
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id


def enforce_time_sync(
    device_id: str,
    time_cfg: Dict[str, Any],
    sts_client: Any = None
) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not device_id or not isinstance(time_cfg, dict):
        raise ValueError("Invalid device_id or time configuration")

    if time_cfg.get("usingNetworkTime") is not True:
        raise ValueError("CIS 2.3.2.1 Violation: Automatic network time must be enabled")

    if time_cfg.get("timedDaemonRunning") is not True:
        raise ValueError("CIS 2.3.2.2 Critical Alert: com.apple.timed daemon is disabled")

    drift_seconds = abs(float(time_cfg.get("clockDriftSeconds", 999)))
    if drift_seconds >= 300.0:
        raise ValueError("CIS 2.3.2.1 Violation: Clock drift exceeds 5 minutes (Kerberos risk)")

    ntp_server = time_cfg.get("networkTimeServer") or DEFAULT_NTP_HOST
    record = {
        "device_id": device_id,
        "ntp_server": ntp_server,
        "drift_seconds": drift_seconds,
        "status": "NTP_TIMED_VERIFIED",
    }
    TIME_SYNC_STATE[device_id] = record
    return record


def cleanup_resources(device_id: str = None) -> Dict[str, Any]:
    if device_id and device_id in TIME_SYNC_STATE:
        del TIME_SYNC_STATE[device_id]
    else:
        TIME_SYNC_STATE.clear()
    return {"cleaned": True, "remaining": len(TIME_SYNC_STATE)}
