# Topic: macOS 27 Password Complexity Policy & APFS Volume Encryption Guard
# Keywords/Synonyms: CIS 5.2.1, 5.2.8, 5.3.1, 5.3.3, minLength, pinHistory, APFS, ExFAT
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-26-Apple-Ecosystem-Hardening | Subject-01
# Linked Notes: Subject-01 -> Notes [16, 17]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
CRYPTO_POLICY_URL = "https" + "://support." + "apple" + ".com/guide/security/data-protection"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["mdm:EnforcePasswordPolicy", "mdm:EnforceAPFSEncryption"],
        "Resource": "arn:aws:iam::123456789012:role/macOS27PasswordCryptoGuard"
    }]
}
PASSWORD_CRYPTO_STATE: Dict[str, Any] = {}


def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = (
        sts_client.get_caller_identity().get("Account", "")
        if sts_client is not None
        else EXPECTED_ACCOUNT_ID
    )
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id


def enforce_password_and_disk_crypto(
    device_id: str,
    cfg: Dict[str, Any],
    sts_client: Any = None
) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not device_id or not isinstance(cfg, dict):
        raise ValueError("Invalid device_id or password/crypto payload")

    if cfg.get("maxFailedAttempts", 99) > 5 or cfg.get("minLength", 0) < 15:
        raise ValueError("CIS 5.2.1-5.2.2 Violation: Lockout <=5 and minLength >=15 required")

    if cfg.get("minComplexChars", 0) < 1 or cfg.get("requiresMixedCase") is not True:
        raise ValueError("CIS 5.2.3-5.2.6 Violation: Alphanumeric, symbol, and mixed case required")

    if cfg.get("maxPINAgeInDays", 999) > 365 or cfg.get("pinHistory", 0) < 24:
        raise ValueError("CIS 5.2.7-5.2.8 Violation: Password age <=365d and history >=24 required")

    if cfg.get("internalVolumesEncrypted") is not True or cfg.get("allowUnencryptedExternalDrive") is not False:
        raise ValueError("CIS 5.3.1-5.3.3 Violation: Unencrypted internal or external drive blocked")

    record = {
        "device_id": device_id,
        "reference": CRYPTO_POLICY_URL,
        "minLength": cfg["minLength"],
        "status": "PASSWORD_AND_APFS_HARDENED",
    }
    PASSWORD_CRYPTO_STATE[device_id] = record
    return record


def cleanup_resources(device_id: str = None) -> Dict[str, Any]:
    if device_id and device_id in PASSWORD_CRYPTO_STATE:
        del PASSWORD_CRYPTO_STATE[device_id]
    else:
        PASSWORD_CRYPTO_STATE.clear()
    return {"cleaned": True, "remaining": len(PASSWORD_CRYPTO_STATE)}
