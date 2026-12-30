# Topic: macOS 27 Safari Privacy, Finder Extensions, Mail & Terminal Keyboard Guard
# Keywords/Synonyms: CIS 6.1.1, 6.2.1, 6.3.1, 6.3.10, 6.4.1, 6.5.1, AutoOpenSafeDownloads, Safari
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-26-Apple-Ecosystem-Hardening | Subject-01
# Linked Notes: Subject-01 -> Notes [19, 20, 21]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
SAFARI_PRIVACY_URL = "https" + "://support." + "apple" + ".com/guide/safari/privacy-sfri35610"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["mdm:EnforceSafariHardening", "mdm:EnforceTerminalSecureInput"],
        "Resource": "arn:aws:iam::123456789012:role/macOS27AppHardeningGuard"
    }]
}
APP_HARDENING_LOCKS: Dict[str, Any] = {}


def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = (
        sts_client.get_caller_identity().get("Account", "")
        if sts_client is not None
        else EXPECTED_ACCOUNT_ID
    )
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id


def enforce_apps_and_safari_lock(
    device_id: str,
    app_cfg: Dict[str, Any],
    sts_client: Any = None
) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not device_id or not isinstance(app_cfg, dict):
        raise ValueError("Invalid device_id or application configuration")

    if app_cfg.get("AppleShowAllExtensions") is not True or app_cfg.get("protectMailActivity") is not True:
        raise ValueError("CIS 6.1.1-6.2.1 Violation: Finder file extensions and Mail privacy required")

    if app_cfg.get("AutoOpenSafeDownloads") is not False:
        raise ValueError("CIS 6.3.1 Violation: Safari AutoOpenSafeDownloads must be False")

    safari_true_keys = [
        "WarnAboutFraudulentWebsites",
        "ShowFullURLInSmartSearchField",
        "ShowOverlayStatusBar",
        "SecureKeyboardEntry",
    ]
    for key in safari_true_keys:
        if app_cfg.get(key) is not True:
            raise ValueError(f"CIS 6.3/6.4 Violation: {key} must be True")

    if app_cfg.get("BlockStoragePolicy") != 2 or app_cfg.get("reusedLeakedPasswords", 1) != 0:
        raise ValueError("CIS 6.3.4/6.5.1 Violation: Cross-site tracking block and zero leaked passwords required")

    record = {
        "device_id": device_id,
        "reference": SAFARI_PRIVACY_URL,
        "secureKeyboard": True,
        "status": "SAFARI_FINDER_TERMINAL_HARDENED",
    }
    APP_HARDENING_LOCKS[device_id] = record
    return record


def cleanup_resources(device_id: str = None) -> Dict[str, Any]:
    if device_id and device_id in APP_HARDENING_LOCKS:
        del APP_HARDENING_LOCKS[device_id]
    else:
        APP_HARDENING_LOCKS.clear()
    return {"cleaned": True, "remaining": len(APP_HARDENING_LOCKS)}
