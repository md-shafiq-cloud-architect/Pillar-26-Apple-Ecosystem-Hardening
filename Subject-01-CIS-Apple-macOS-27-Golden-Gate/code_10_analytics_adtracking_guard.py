# Topic: macOS 27 Diagnostics Telemetry & Ad Tracking Suppression Guard
# Keywords/Synonyms: CIS 2.6.3.1, 2.6.3.5, 2.6.4, AutoSubmit, SiriDataSharing, AdTracking
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-26-Apple-Ecosystem-Hardening | Subject-01
# Linked Notes: Subject-01 -> Notes [9, 10]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
PRIVACY_TELEMETRY_URL = "https" + "://support." + "apple" + ".com/guide/deployment/privacy"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["mdm:SuppressTelemetry", "mdm:DisableAdTracking"],
        "Resource": "arn:aws:iam::123456789012:role/macOS27TelemetryGuard"
    }]
}
TELEMETRY_LOCKS: Dict[str, Any] = {}


def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = (
        sts_client.get_caller_identity().get("Account", "")
        if sts_client is not None
        else EXPECTED_ACCOUNT_ID
    )
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id


def enforce_telemetry_and_ad_lock(
    device_id: str,
    diag_cfg: Dict[str, Any],
    sts_client: Any = None
) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not device_id or not isinstance(diag_cfg, dict):
        raise ValueError("Invalid device_id or telemetry configuration")

    false_flags = [
        "AutoSubmit",
        "AXSAudioDonationSiriImprovementEnabled",
        "allowDiagnosticSubmission",
        "shareiCloudAnalytics",
        "allowApplePersonalizedAdvertising",
    ]
    for flag in false_flags:
        if diag_cfg.get(flag) is not False:
            raise ValueError(f"CIS 2.6.3/2.6.4 Violation: {flag} must be False")

    if diag_cfg.get("SiriDataSharingOptInStatus") != 2:
        raise ValueError("CIS 2.6.3.2 Violation: Siri Data Sharing Opt-In Status must equal 2")

    record = {
        "device_id": device_id,
        "reference": PRIVACY_TELEMETRY_URL,
        "siri_opt_in": 2,
        "status": "TELEMETRY_ADS_SUPPRESSED",
    }
    TELEMETRY_LOCKS[device_id] = record
    return record


def cleanup_resources(device_id: str = None) -> Dict[str, Any]:
    if device_id and device_id in TELEMETRY_LOCKS:
        del TELEMETRY_LOCKS[device_id]
    else:
        TELEMETRY_LOCKS.clear()
    return {"cleaned": True, "remaining": len(TELEMETRY_LOCKS)}
