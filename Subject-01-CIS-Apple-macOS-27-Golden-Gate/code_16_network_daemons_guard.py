# Topic: macOS 27 Bonjour Multicast, Apache HTTP & NFS Server Lockdown Guard
# Keywords/Synonyms: CIS 4.1, 4.2, 4.3, NoMulticastAdvertisements, apachectl, nfsd
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-26-Apple-Ecosystem-Hardening | Subject-01
# Linked Notes: Subject-01 -> Notes [15]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
NET_HARDEN_URL = "https" + "://support." + "apple" + ".com/guide/deployment/network-services"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["mdm:DisableBonjourMulticast", "mdm:StopLegacyNetworkDaemons"],
        "Resource": "arn:aws:iam::123456789012:role/macOS27NetworkDaemonGuard"
    }]
}
NET_DAEMON_LOCKS: Dict[str, Any] = {}


def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = (
        sts_client.get_caller_identity().get("Account", "")
        if sts_client is not None
        else EXPECTED_ACCOUNT_ID
    )
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id


def enforce_network_daemons_off(
    device_id: str,
    net_cfg: Dict[str, Any],
    sts_client: Any = None
) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not device_id or not isinstance(net_cfg, dict):
        raise ValueError("Invalid device_id or network daemon payload")

    if net_cfg.get("NoMulticastAdvertisements") is not True:
        raise ValueError("CIS 4.1 Violation: Bonjour NoMulticastAdvertisements must be True")

    if net_cfg.get("httpdRunning") is True:
        raise ValueError("CIS 4.2 Violation: Built-in Apache HTTP server must be disabled")

    if net_cfg.get("nfsdRunning") is True or net_cfg.get("etcExportsExists") is True:
        raise ValueError("CIS 4.3 Violation: NFS server and /etc/exports must be removed")

    record = {
        "device_id": device_id,
        "reference": NET_HARDEN_URL,
        "bonjourDisabled": True,
        "status": "NETWORK_DAEMONS_LOCKED",
    }
    NET_DAEMON_LOCKS[device_id] = record
    return record


def cleanup_resources(device_id: str = None) -> Dict[str, Any]:
    if device_id and device_id in NET_DAEMON_LOCKS:
        del NET_DAEMON_LOCKS[device_id]
    else:
        NET_DAEMON_LOCKS.clear()
    return {"cleaned": True, "remaining": len(NET_DAEMON_LOCKS)}
