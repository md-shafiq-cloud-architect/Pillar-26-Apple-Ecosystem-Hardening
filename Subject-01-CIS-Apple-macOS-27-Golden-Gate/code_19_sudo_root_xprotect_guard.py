# Topic: macOS 27 Sudo Zero-Timeout, Root Account Disable & XProtect Guard
# Keywords/Synonyms: CIS 5.4, 5.5, 5.6, 5.7, 5.8, 5.9, 5.10, 5.11, timestamp_timeout, XProtect
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-26-Apple-Ecosystem-Hardening | Subject-01
# Linked Notes: Subject-01 -> Notes [17, 18]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
PRIV_ESC_URL = "https" + "://support." + "apple" + ".com/guide/security/macos-malware-defenses"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["mdm:EnforceSudoersHardening", "mdm:VerifyXProtectStatus"],
        "Resource": "arn:aws:iam::123456789012:role/macOS27SudoXProtectGuard"
    }]
}
SUDO_XPROTECT_REGISTRY: Dict[str, Any] = {}


def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = (
        sts_client.get_caller_identity().get("Account", "")
        if sts_client is not None
        else EXPECTED_ACCOUNT_ID
    )
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id


def enforce_sudo_root_and_xprotect(
    device_id: str,
    priv_cfg: Dict[str, Any],
    sts_client: Any = None
) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not device_id or not isinstance(priv_cfg, dict):
        raise ValueError("Invalid device_id or privilege escalation payload")

    if priv_cfg.get("sudoTimestampTimeout") != 0 or priv_cfg.get("sudoTimestampType") != "tty":
        raise ValueError("CIS 5.4-5.5 Violation: Sudo requires timestamp_timeout=0 and tty isolation")

    if priv_cfg.get("rootAccountDisabled") is not True or priv_cfg.get("guestFolderExists") is True:
        raise ValueError("CIS 5.6/5.9 Violation: Root account must be disabled and /Users/Guest removed")

    if priv_cfg.get("adminCanHijackLockedSession") is True or priv_cfg.get("policyBannerExists") is not True:
        raise ValueError("CIS 5.7-5.8 Violation: Locked session hijack blocked and PolicyBanner required")

    if priv_cfg.get("xprotectUpdated") is not True or priv_cfg.get("sudoLoggingEnabled") is not True:
        raise ValueError("CIS 5.10-5.11 Violation: XProtect must be updated and sudo logging active")

    record = {
        "device_id": device_id,
        "reference": PRIV_ESC_URL,
        "sudoTimeout": 0,
        "status": "SUDO_ROOT_XPROTECT_LOCKED",
    }
    SUDO_XPROTECT_REGISTRY[device_id] = record
    return record


def cleanup_resources(device_id: str = None) -> Dict[str, Any]:
    if device_id and device_id in SUDO_XPROTECT_REGISTRY:
        del SUDO_XPROTECT_REGISTRY[device_id]
    else:
        SUDO_XPROTECT_REGISTRY.clear()
    return {"cleaned": True, "remaining": len(SUDO_XPROTECT_REGISTRY)}
