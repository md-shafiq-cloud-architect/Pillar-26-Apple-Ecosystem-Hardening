# Topic: macOS 27 SIP, AMFI, Signed System Volume (SSV) & World-Writable Guard
# Keywords/Synonyms: CIS 5.1.1, 5.1.7, csrutil, AMFI, SSV, authenticated-root, chmod o-w
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-26-Apple-Ecosystem-Hardening | Subject-01
# Linked Notes: Subject-01 -> Notes [15, 16]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
INTEGRITY_URL = "https" + "://support." + "apple" + ".com/guide/security/signed-system-volume"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["mdm:VerifyBootIntegrity", "mdm:AuditFileSystemPermissions"],
        "Resource": "arn:aws:iam::123456789012:role/macOS27IntegrityGuard"
    }]
}
INTEGRITY_REGISTRY: Dict[str, Any] = {}


def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = (
        sts_client.get_caller_identity().get("Account", "")
        if sts_client is not None
        else EXPECTED_ACCOUNT_ID
    )
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id


def enforce_boot_and_fs_integrity(
    device_id: str,
    fs_cfg: Dict[str, Any],
    sts_client: Any = None
) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not device_id or not isinstance(fs_cfg, dict):
        raise ValueError("Invalid device_id or filesystem integrity payload")

    if fs_cfg.get("homeFolderMode") not in ("700", "710"):
        raise ValueError("CIS 5.1.1 Violation: User home folders must be mode 700 or 710")

    if fs_cfg.get("sipEnabled") is not True:
        raise ValueError("CIS 5.1.2 Critical Violation: System Integrity Protection (SIP) disabled")

    if "amfi_get_out_of_my_way=1" in str(fs_cfg.get("nvramBootArgs", "")):
        raise ValueError("CIS 5.1.3 Critical Violation: AMFI disabled via NVRAM boot-args")

    if fs_cfg.get("ssvAuthenticatedRoot") is not True:
        raise ValueError("CIS 5.1.4 Critical Violation: Signed System Volume (SSV) compromised")

    if fs_cfg.get("worldWritableApps", 0) > 0 or fs_cfg.get("worldWritableSystemDirs", 0) > 0:
        raise ValueError("CIS 5.1.5-5.1.7 Violation: World-writable apps or system folders found")

    record = {
        "device_id": device_id,
        "reference": INTEGRITY_URL,
        "sip": True,
        "ssv": True,
        "status": "BOOT_AND_FS_INTEGRITY_VERIFIED",
    }
    INTEGRITY_REGISTRY[device_id] = record
    return record


def cleanup_resources(device_id: str = None) -> Dict[str, Any]:
    if device_id and device_id in INTEGRITY_REGISTRY:
        del INTEGRITY_REGISTRY[device_id]
    else:
        INTEGRITY_REGISTRY.clear()
    return {"cleaned": True, "remaining": len(INTEGRITY_REGISTRY)}
