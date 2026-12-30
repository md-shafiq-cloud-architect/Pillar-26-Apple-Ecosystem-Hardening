# Subject-02-CIS-Apple-iPadOS-26

Zero-Trust MDM & DevSecOps guards mapped to **CIS Apple iPadOS 26 Benchmark (v2.0.0 - 11-30-2026)**.

---

## `code_01_byod_enrollment_consent_guard.py`
### Architect X-Ray (CIS 2.1.1-2.1.2 | Notes: `[1, 2]`)
- **Threat Blocked:** Ensures user consent message on BYOD enrollment while keeping profile removal set to Always.
- **Trade-off:** Users can manually remove the MDM profile on personal BYOD iPads.
- **Async Q&A:** Q: How to enroll corporate iPads? A: Supervised mode via ADE/ABM. | Q: BYOD removal setting? A: Always.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_byod_enrollment_consent()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(device_id)` to clear active locks.

---

## `code_02_byod_siri_icloud_backup_guard.py`
### Architect X-Ray (CIS 2.2.1.1-2.2.1.3 | Notes: `[2]`)
- **Threat Blocked:** Blocks lock-screen Siri data leaks, stops managed app iCloud sync, and forces encrypted backups.
- **Trade-off:** Local Finder/iTunes backups require an encryption password.
- **Async Q&A:** Q: Why block managed app iCloud sync? A: Prevents corporate data leakage to personal iCloud. | Q: Are iCloud backups encrypted? A: Yes, by default.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_siri_icloud_and_backups()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(device_id)` to clear active locks.

---

## `code_03_byod_tls_time_ads_guard.py`
### Architect X-Ray (CIS 2.2.1.4-2.2.1.6 | Notes: `[2]`)
- **Threat Blocked:** Blocks users from trusting rogue TLS certificates, enforces network time, and disables Apple ad tracking.
- **Trade-off:** Self-signed internal web portals require trusted enterprise root CAs.
- **Async Q&A:** Q: Why block untrusted TLS prompts? A: Stops Man-in-the-Middle attacks. | Q: Why force auto time? A: Preserves auth tokens and logs.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_tls_time_and_ads()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(device_id)` to clear active locks.

---

## `code_04_byod_managed_openin_airdrop_guard.py`
### Architect X-Ray (CIS 2.2.1.7-2.2.1.9 | Notes: `[2, 3]`)
- **Threat Blocked:** Enforces Managed Open-In container boundaries and treats AirDrop as an untrusted external destination.
- **Trade-off:** Users cannot AirDrop corporate documents to unmanaged personal devices.
- **Async Q&A:** Q: Does Treat AirDrop as unmanaged block incoming files? A: No, it blocks outbound managed files. | Q: What enforces DLP boundaries? A: Managed Open-In.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_managed_openin_and_airdrop()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(device_id)` to clear active locks.

---

## `code_05_byod_handoff_watch_lockscreen_guard.py`
### Architect X-Ray (CIS 2.2.1.10-2.2.1.14 | Notes: `[3]`)
- **Threat Blocked:** Blocks Handoff, diagnostic telemetry, and lock-screen Control/Notification Center while requiring Watch wrist detection.
- **Trade-off:** Thieves cannot toggle Airplane Mode from the lock screen, forcing a power-down.
- **Async Q&A:** Q: Why hide lock-screen notifications? A: Prevents 2FA code theft. | Q: Why enforce Watch wrist detection? A: Locks removed watches automatically.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_lockscreen_and_handoff_guard()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(device_id)` to clear active locks.

---
## `code_06_byod_safari_domains_guard.py`
### Architect X-Ray (CIS 2.2.2.1-2.3.1 | Notes: `[2, 3]`)
- **Threat Blocked:** Enforces Safari anti-phishing warnings, restricts third-party cookies, and isolates Managed Safari Web Domains.
- **Trade-off:** Third-party cross-site tracking cookies are blocked.
- **Async Q&A:** Q: Which cookie policy mitigates HEIST? A: From websites I visit or current website only. | Q: Why configure Managed Domains? A: Keeps downloads inside managed apps.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_safari_and_managed_domains()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(device_id)` to clear active locks.

---

## `code_07_byod_passcode_policy_guard.py`
### Architect X-Ray (CIS 2.4.1-2.4.6 | Notes: `[3, 4]`)
- **Threat Blocked:** Blocks simple passcodes, requires >=6-char alphanumeric codes, <=2m Auto-Lock, immediate grace, and 6-try wipe.
- **Trade-off:** 6 failed passcode attempts wipe cryptographic keys permanently.
- **Async Q&A:** Q: Max Auto-Lock timer? A: 2 minutes. | Q: Grace period setting? A: Immediately (0 seconds).

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_ipados_passcode_policy()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(device_id)` to clear active locks.

---

## `code_08_byod_wifi_vpn_ddm_guard.py`
### Architect X-Ray (CIS 2.5.1, 2.6.1, DDM | Notes: `[4]`)
- **Threat Blocked:** Disables MAC randomization on corporate Wi-Fi for NAC/ACL stability, enforces Per-App VPN, and locks DDM updates.
- **Trade-off:** Requires per-SSID Wi-Fi profile deployment via MDM.
- **Async Q&A:** Q: Why disable MAC randomization on corporate Wi-Fi? A: Prevents NAC/ACL lockouts. | Q: Best VPN architecture? A: Per-App VPN.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_wifi_vpn_and_ddm()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(device_id)` to clear active locks.

---

## `code_09_byod_mail_notifications_guard.py`
### Architect X-Ray (CIS 2.7.1-2.8.1 | Notes: `[4, 5]`)
- **Threat Blocked:** Stops moving corporate emails to personal accounts, blocks Mail Drop uploads, and locks managed app notifications.
- **Trade-off:** Large attachments cannot bypass DLP via Apple Mail Drop.
- **Async Q&A:** Q: Why disable Mail Drop? A: Stops unmonitored iCloud attachment sharing. | Q: How do managed notifications appear? A: Greyed out in Settings.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_mail_and_notifications()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(device_id)` to clear active locks.

---

## `code_10_byod_apple_intelligence_pcc_guard.py`
### Architect X-Ray (CIS 2.9.1-3.1.1 | Notes: `[5]`)
- **Threat Blocked:** Disables ChatGPT/external AI extensions, Notes/Mail/Safari AI summaries, and blocks Private Cloud Compute DNS relays.
- **Trade-off:** Removes generative AI summarization and Writing Tools in managed contexts.
- **Async Q&A:** Q: Which payload disables AI features? A: com.apple.applicationaccess. | Q: How to block PCC? A: DNS/firewall block on apple-relay endpoints.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_ipados_ai_and_pcc_lock()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(device_id)` to clear active locks.

---
