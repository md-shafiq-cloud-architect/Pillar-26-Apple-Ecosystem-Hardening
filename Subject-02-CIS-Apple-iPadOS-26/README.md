![Hardened](https://img.shields.io/badge/HARDENED%20%26%20VERIFIED-100%25-brightgreen?style=for-the-badge) ![Vulnerable](https://img.shields.io/badge/VULNERABLE%20%2F%20FAILED-0-success?style=for-the-badge) ![Guards](https://img.shields.io/badge/1749%20GUARDS-VERIFIED-blue?style=for-the-badge) ![Watchdog](https://img.shields.io/badge/WATCHDOG%20BOT%20V4.0-ACTIVE-red?style=for-the-badge)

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
## `code_11_byod_per_app_camera_guard.py`
### Architect X-Ray (iPadOS 26 Camera Allowlist | Notes: `[2]`)
- **Threat Blocked:** Blocks global camera usage while permitting only allowlisted enterprise apps via allowedCameraRestrictionBundleIDs.
- **Trade-off:** Unapproved video/scanner apps lose camera access until allowlisted.
- **Async Q&A:** Q: Which key allows per-app camera access? A: allowedCameraRestrictionBundleIDs. | Q: Global camera setting? A: Restricted.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_per_app_camera_allowlist()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(device_id)` to clear active locks.

---

## `code_12_byod_url_filtering_api_guard.py`
### Architect X-Ray (iPadOS 26 URL Filtering API | Notes: `[2]`)
- **Threat Blocked:** Enforces system-wide web threat protection using iPadOS 26 Network Extension URL Filtering API with PIR privacy.
- **Trade-off:** Requires a compatible enterprise Network Extension filter provider.
- **Async Q&A:** Q: How does URL Filtering preserve privacy? A: Uses Private Information Retrieval (PIR). | Q: Scope? A: System-wide.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_url_filtering_api()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(device_id)` to clear active locks.

---

## `code_13_byod_wipe_free_migration_guard.py`
### Architect X-Ray (iPadOS 26 Wipe-Free Migration | Notes: `[1, 4]`)
- **Threat Blocked:** Verifies ADE supervision and authorizes Apple Business Manager Wipe-Free MDM Migration without factory resets.
- **Trade-off:** Requires device registration inside Apple Business Manager (ABM).
- **Async Q&A:** Q: Does Wipe-Free Migration erase user data? A: No, it migrates MDM servers seamlessly. | Q: Prerequisite? A: ADE enrollment.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_wipe_free_mdm_migration()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(device_id)` to clear active locks.

---

## `code_14_byod_return_to_service_guard.py`
### Architect X-Ray (iPadOS 26 Return to Service | Notes: `[4]`)
- **Threat Blocked:** Wipes user data cleanly on shared iPads while preserving managed app binaries and isolating ephemeral AirPods pairing.
- **Trade-off:** User session data is wiped immediately upon Return to Service trigger.
- **Async Q&A:** Q: Why preserve managed app binaries? A: Eliminates re-download bandwidth delays. | Q: Audio pairing key? A: audio-accessory.settings.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_return_to_service_guard()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(device_id)` to clear active locks.

---

## `code_15_byod_external_ai_declaration_guard.py`
### Architect X-Ray (iPadOS 26 DDM AI Lock | Notes: `[5]`)
- **Threat Blocked:** Enforces declarative external-intelligence.settings to block ChatGPT routing and Apple Intelligence in Shortcuts.
- **Trade-off:** Disables generative AI actions inside custom user Shortcuts workflows.
- **Async Q&A:** Q: Which DDM declaration governs external AI? A: com.apple.configuration.external-intelligence.settings. | Q: Shortcuts AI? A: Blocked.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_external_ai_declaration()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(device_id)` to clear active locks.

---

## `code_16_byod_vpp_app_distribution_guard.py`
### Architect X-Ray (CIS 2.0 ABM Apps & Books | Notes: `[1]`)
- **Threat Blocked:** Enforces revocable org-owned app licensing via ABM Apps and Books (VPP) and auto-removes apps upon unenrollment.
- **Trade-off:** Managed apps are deleted automatically if the user removes the BYOD profile.
- **Async Q&A:** Q: What replaced legacy VPP? A: Apple Business Manager Apps and Books. | Q: DLP benefit? A: Auto-app wipe on unenroll.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_vpp_managed_apps()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(device_id)` to clear active locks.

---

## `code_17_byod_pcc_multi_endpoint_dns_guard.py`
### Architect X-Ray (CIS 2.9 PCC All 4 Relays | Notes: `[5]`)
- **Threat Blocked:** Sinkholes all four Apple Private Cloud Compute relay domains at the DNS/firewall layer for strict on-device compliance.
- **Trade-off:** Complex generative AI tasks requiring PCC cloud offload will fail.
- **Async Q&A:** Q: How many PCC relay endpoints must be sinkholed? A: All 4 Cloudflare/Fastly/Apple relay domains. | Q: Why DNS block? A: No native iOS toggle exists.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_pcc_all_relays_blocked()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(device_id)` to clear active locks.

---

## `code_18_byod_safari_heist_cookie_guard.py`
### Architect X-Ray (CIS 2.2.2.2 HEIST Mitigation | Notes: `[3]`)
- **Threat Blocked:** Blocks third-party cross-site cookies and enforces Intelligent Tracking Prevention to mitigate HEIST side-channel leaks.
- **Trade-off:** Legacy cross-domain SSO widgets relying on third-party cookies may break.
- **Async Q&A:** Q: Which exploit does cookie isolation mitigate? A: HEIST side-channel attacks. | Q: Allowed cookie modes? A: Visited or current site only.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_safari_cookie_isolation()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(device_id)` to clear active locks.

---

## `code_19_byod_lockscreen_forensic_power_guard.py`
### Architect X-Ray (CIS 2.2.1.13-2.2.1.14 | Notes: `[3]`)
- **Threat Blocked:** Blocks lock-screen Control Center, Notifications, and USB accessories so thieves cannot enable Airplane Mode.
- **Trade-off:** Forces thieves to power off the device, purging in-memory encryption keys.
- **Async Q&A:** Q: Why block lock-screen Control Center? A: Prevents disabling Wi-Fi/Cellular tracking. | Q: USB setting? A: Restricted while locked.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_lockscreen_forensic_protection()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(device_id)` to clear active locks.

---

## `code_20_supervised_profile_removal_guard.py`
### Architect X-Ray (CIS 3.1.1 Supervised Lock | Notes: `[1, 5]`)
- **Threat Blocked:** Locks MDM profile removal to Never on Supervised Institutionally-Owned iPads to prevent user tampering.
- **Trade-off:** Requires MDM wipe or Wipe-Free Migration to remove the management profile.
- **Async Q&A:** Q: Required ownership for profile removal = Never? A: Institutionally-Owned Supervised. | Q: BYOD setting? A: Always.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_supervised_profile_non_removal()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(device_id)` to clear active locks.

---
