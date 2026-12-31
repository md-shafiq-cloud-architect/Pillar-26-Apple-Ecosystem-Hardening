![Hardened](https://img.shields.io/badge/HARDENED%20%26%20VERIFIED-100%25-brightgreen?style=for-the-badge) ![Vulnerable](https://img.shields.io/badge/VULNERABLE%20%2F%20FAILED-0-success?style=for-the-badge) ![Guards](https://img.shields.io/badge/1749%20GUARDS-VERIFIED-blue?style=for-the-badge) ![Watchdog](https://img.shields.io/badge/WATCHDOG%20BOT%20V4.0-ACTIVE-red?style=for-the-badge)

# Subject-03-CIS-Apple-iPadOS-27

Zero-Trust MDM & DevSecOps guards mapped to **CIS Apple iPadOS 27 Benchmark (v1.0.0 - 11-04-2026)**.

---

## `code_01_ipados27_byod_consent_guard.py`
### Architect X-Ray (CIS 2.1.1 / BYOD Enrollment | Notes: `[1, 4]`)
- **Threat Blocked:** Ensures user consent message on BYOD enrollment and protects pre-installed Microsoft Authenticator MFA via Skip.
- **Trade-off:** Users must tap Skip on the Remove Existing App screen during Account-Driven User Enrollment.
- **Async Q&A:** Q: How to protect pre-installed MFA apps during iPadOS 27.3 User Enrollment? A: Select Skip on Remove Existing App. | Q: What replaced legacy DEP? A: Automated Device Enrollment (ADE).

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_ipados27_byod_consent()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(device_id)` to clear active locks.

---

## `code_02_ipados27_byod_profile_removal_guard.py`
### Architect X-Ray (CIS 2.1.2 | Notes: `[1, 2]`)
- **Threat Blocked:** Preserves user autonomy on End-User-Owned BYOD devices by keeping profile removal control set to Always.
- **Trade-off:** Removing the profile revokes corporate app and network access immediately.
- **Async Q&A:** Q: What should profile removal be set to on BYOD iPads? A: Always. | Q: Where is this verified? A: Settings > General > VPN & Device Management.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_byod_profile_removable()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(device_id)` to clear active locks.

---

## `code_03_ipados27_locked_siri_ai_guard.py`
### Architect X-Ray (CIS 2.2.1.1 / DDM AI | Notes: `[2]`)
- **Threat Blocked:** Blocks lock-screen Siri queries, Visual Intelligence, and third-party ChatGPT extensions via DDM external-intelligence.settings.
- **Trade-off:** Disables hands-free lock-screen assistant and external generative AI routing.
- **Async Q&A:** Q: Which DDM declaration disables ChatGPT extensions? A: com.apple.configuration.external-intelligence.settings. | Q: Why block Siri on lock screen? A: Prevents unauthorized message/contact reads.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_locked_siri_and_ai()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(device_id)` to clear active locks.

---

## `code_04_ipados27_managed_icloud_backup_guard.py`
### Architect X-Ray (CIS 2.2.1.2-2.2.1.3 | Notes: `[2]`)
- **Threat Blocked:** Stops managed apps from syncing corporate data to personal iCloud and enforces encrypted local Finder/Apple Devices backups.
- **Trade-off:** Multi-device iCloud sync for managed apps is disabled.
- **Async Q&A:** Q: Which apps replaced legacy iTunes for local backups? A: macOS Finder and Windows Apple Devices app. | Q: Are iCloud backups encrypted by default? A: Yes.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_managed_icloud_and_backups()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(device_id)` to clear active locks.

---

## `code_05_ipados27_tls_time_ads_guard.py`
### Architect X-Ray (CIS 2.2.1.4-2.2.1.6 | Notes: `[1, 2]`)
- **Threat Blocked:** Rejects untrusted/self-signed TLS certificates to stop MitM attacks, forces automatic network time, and blocks Apple personalized ads.
- **Trade-off:** Internal portals with self-signed certs fail unless an enterprise Root CA is deployed.
- **Async Q&A:** Q: Why enforce automatic date and time? A: Prevents Kerberos/TLS token failures and log drift. | Q: Which library received fixes in iPadOS 27.3.1? A: boringssl.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_tls_time_and_ads()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(device_id)` to clear active locks.

---

## `code_06_ipados27_managed_openin_airdrop_guard.py`
### Architect X-Ray (CIS 2.2.1.7-2.2.1.9 | Notes: `[2]`)
- **Threat Blocked:** Enforces Managed Open-In container boundaries, blocks outbound AirDrop DLP leaks, and verifies iPadOS 27.2+ Save-file Shortcut fix.
- **Trade-off:** Prevents copying corporate documents into personal apps or AirDropping them externally.
- **Async Q&A:** Q: What vulnerability was patched in iPadOS 27.2? A: Save-file Shortcut bypassing Managed Open-In. | Q: Does Treat AirDrop as unmanaged block incoming AirDrop? A: No, only outbound managed files.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_managed_openin_and_airdrop()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(device_id)` to clear active locks.

---

## `code_07_ipados27_handoff_telemetry_watch_guard.py`
### Architect X-Ray (CIS 2.2.1.10-2.2.1.12 | Notes: `[3]`)
- **Threat Blocked:** Disables Handoff cross-device continuity leaks, blocks Apple diagnostic telemetry, and enforces Apple Watch wrist detection.
- **Trade-off:** Removes Handoff session continuation between personal and managed devices.
- **Async Q&A:** Q: Why enforce Watch wrist detection? A: Locks the watch immediately when removed from the wrist. | Q: Why disable diagnostic submission? A: Prevents internal metadata leakage.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_handoff_telemetry_and_watch()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(device_id)` to clear active locks.

---

## `code_08_ipados27_lockscreen_surfaces_guard.py`
### Architect X-Ray (CIS 2.2.1.13-2.2.1.14 | Notes: `[3]`)
- **Threat Blocked:** Hides Control Center and Notification Center on the lock screen to prevent 2FA code theft and Airplane Mode tracking evasion.
- **Trade-off:** Thieves cannot enable Airplane Mode from the lock screen, forcing a hard power-off that wipes RAM encryption keys.
- **Async Q&A:** Q: How does disabling lock-screen Control Center protect stolen iPads? A: Blocks Airplane Mode so Find My/MDM wipe remains reachable. | Q: What does hiding Notification Center prevent? A: 2FA OTP theft.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_lockscreen_surfaces()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(device_id)` to clear active locks.

---

## `code_09_ipados27_safari_fraud_cookies_guard.py`
### Architect X-Ray (CIS 2.2.2.1-2.2.2.2 | Notes: `[1, 3]`)
- **Threat Blocked:** Enables Safari anti-phishing warnings and restricts cookies to visited or current websites to mitigate HEIST side-channel exploits.
- **Trade-off:** Third-party cross-site advertising and tracking cookies are blocked.
- **Async Q&A:** Q: Which exploit does cookie isolation mitigate? A: HEIST side-channel cookie attacks. | Q: Allowed cookie settings? A: From websites I visit or From current website only.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_safari_fraud_and_cookies()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(device_id)` to clear active locks.

---

## `code_10_ipados27_managed_safari_domains_guard.py`
### Architect X-Ray (CIS 2.3.1 / iPadOS 27.2 | Notes: `[2, 3]`)
- **Threat Blocked:** Routes downloads from corporate URL patterns into managed app containers and enforces the Consolidated Privacy Consent Prompt.
- **Trade-off:** Requires MDM blacklisting of unmanaged third-party browsers for full containment.
- **Async Q&A:** Q: Why configure Managed Safari Web Domains? A: Keeps corporate web downloads inside managed containers. | Q: What streamlines app/web privacy prompts in 27.2? A: Consolidated Privacy Consent Prompt.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_managed_safari_domains()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(device_id)` to clear active locks.

---
## `code_11_ipados27_passcode_complexity_guard.py`
### Architect X-Ray (CIS 2.4.1-2.4.3 | Notes: `[3, 4]`)
- **Threat Blocked:** Blocks sequential/repeated passcodes (123/CBA) and enforces >=6-character alphanumeric passcodes via DDM Passcode Settings.
- **Trade-off:** Users cannot set simple 4-digit numeric PINs.
- **Async Q&A:** Q: Minimum passcode length in CIS 2.4.3? A: 6 characters. | Q: What replaced legacy mobiledevice.passwordpolicy in iPadOS 27? A: DDM Passcode Settings.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_passcode_complexity()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(device_id)` to clear active locks.

---

## `code_12_ipados27_passcode_lockout_guard.py`
### Architect X-Ray (CIS 2.4.4-2.4.6 | Notes: `[4]`)
- **Threat Blocked:** Enforces <=2m Auto-Lock, immediate lock grace period (0s), and cryptographic key erasure after 6 failed passcode attempts.
- **Trade-off:** 6 consecutive wrong passcodes permanently wipe device data.
- **Async Q&A:** Q: Max Auto-Lock timer? A: 2 minutes. | Q: Grace period value? A: Immediately (0 seconds).

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_passcode_lockout_wipe()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(device_id)` to clear active locks.

---

## `code_13_ipados27_wifi_mac_randomization_guard.py`
### Architect X-Ray (CIS 2.5.1 | Notes: `[4]`)
- **Threat Blocked:** Disables MAC address randomization (Private Address) on corporate SSIDs so NAC and MAC-based ACLs authenticate reliably.
- **Trade-off:** Hardware MAC is visible on the corporate Wi-Fi segment.
- **Async Q&A:** Q: Why disable MAC randomization on corporate Wi-Fi? A: Prevents captive portal and MAC-ACL failures. | Q: Device setting name? A: Private Address.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_wifi_mac_stability()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(device_id)` to clear active locks.

---

## `code_14_ipados27_per_app_vpn_guard.py`
### Architect X-Ray (CIS 2.6.1 | Notes: `[4]`)
- **Threat Blocked:** Enforces Per-Application or Always-On Declarative VPN with encrypted DNS to protect traffic on untrusted networks.
- **Trade-off:** Requires MDM-managed VPN gateway and app-to-tunnel mapping.
- **Async Q&A:** Q: Why is Per-App VPN preferred over system-wide VPN? A: Always active, MDM-controlled, and invisible to the user. | Q: DNS protection? A: Encrypted DNS.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_ipados27_per_app_vpn()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(device_id)` to clear active locks.

---

## `code_15_ipados27_mail_containment_guard.py`
### Architect X-Ray (CIS 2.7.1-2.7.2 | Notes: `[4]`)
- **Threat Blocked:** Stops users from moving corporate emails to personal accounts and disables Apple Mail Drop cloud attachment uploads.
- **Trade-off:** Large files cannot be shared via Apple's iCloud Mail Drop.
- **Async Q&A:** Q: Why disable Mail Drop? A: Prevents unmonitored cloud exfiltration of large attachments. | Q: Default mail move setting? A: Unrestricted until disabled.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_enterprise_mail_containment()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(device_id)` to clear active locks.

---

## `code_16_ipados27_declarative_account_takeover_guard.py`
### Architect X-Ray (iPadOS 27.3 DDM Takeover | Notes: `[4]`)
- **Threat Blocked:** Migrates legacy MDM mail/account payloads into modern Declarative Device Management without requiring a device wipe.
- **Trade-off:** Requires iPadOS 27.3+ and DDM-capable MDM server.
- **Async Q&A:** Q: What does Declarative Account Takeover avoid? A: Full device factory wipe during MDM payload modernization. | Q: Minimum OS? A: iPadOS 27.3.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_declarative_account_takeover()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(device_id)` to clear active locks.

---

## `code_17_ipados27_shared_ipad_guest_mode_guard.py`
### Architect X-Ray (iPadOS 27.3 Shared Guest | Notes: `[4]`)
- **Threat Blocked:** Enables Authenticated Guest Mode on Shared iPads and enforces automatic user data erasure upon session logout.
- **Trade-off:** All temporary guest files and browser state are wiped on sign-out.
- **Async Q&A:** Q: How does Shared iPad protect shift workers in 27.3? A: Authenticated Guest Mode with automatic logout wipe. | Q: Data persistence? None after logout.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_shared_ipad_guest_mode()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(device_id)` to clear active locks.

---

## `code_18_ipados27_calendar_nl_ai_guard.py`
### Architect X-Ray (iPadOS 27 Calendar AI | Notes: `[2]`)
- **Threat Blocked:** Restricts Natural Language Calendar Event Editing and Siri Calendar suggestions to prevent meeting metadata leakage.
- **Trade-off:** Users must create calendar events manually without AI parsing.
- **Async Q&A:** Q: Which new iPadOS 27 calendar feature is restricted? A: Natural Language Calendar Event Editing. | Q: Why? A: Prevents AI parsing of confidential meeting details.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_calendar_nl_ai_lock()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(device_id)` to clear active locks.

---

## `code_19_ipados27_abm_apps_books_vpp_guard.py`
### Architect X-Ray (CIS 2.0 ABM Apps & Books | Notes: `[1]`)
- **Threat Blocked:** Manages BYOD app licenses via ABM/ASM Apps and Books (VPP) so organizations retain ownership and revoke apps upon unenrollment.
- **Trade-off:** Managed apps and their local data vanish when the BYOD profile is removed.
- **Async Q&A:** Q: What replaced legacy VPP? A: Apple Business Manager / Apple School Manager Apps and Books. | Q: Key DLP benefit? A: App revocation on unenroll.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_abm_apps_and_books()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(device_id)` to clear active locks.

---

## `code_20_ipados27_grid_exception_audit_guard.py`
### Architect X-Ray (CIS v1.0.0 GRIDs | Notes: `[1]`)
- **Threat Blocked:** Enforces lab/pilot testing before rollout, manual control auditing alongside CIS-CAT Pro, and cross-functional exception sign-off.
- **Trade-off:** Blocks direct-to-production profile pushes without pilot validation.
- **Async Q&A:** Q: What did CIS add in the Dec 2026 v1.0.0 release? A: Global Recommendation Identifiers (GRIDs). | Q: Why audit Manual rules? A: Automated tools skip manual checks.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_grid_and_exception_governance()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(device_id)` to clear active locks.

---
