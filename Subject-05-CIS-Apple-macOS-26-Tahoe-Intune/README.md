![Hardened](https://img.shields.io/badge/HARDENED%20%26%20VERIFIED-100%25-brightgreen?style=for-the-badge) ![Vulnerable](https://img.shields.io/badge/VULNERABLE%20%2F%20FAILED-0-success?style=for-the-badge) ![Guards](https://img.shields.io/badge/1749%20GUARDS-VERIFIED-blue?style=for-the-badge) ![Watchdog](https://img.shields.io/badge/WATCHDOG%20BOT%20V4.0-ACTIVE-red?style=for-the-badge)

# Subject-05-CIS-Apple-macOS-26-Tahoe-Intune

Zero-Trust Microsoft Intune & DevSecOps guards mapped to **CIS Apple MacOS 26 Tahoe Intune Benchmark (v1.0.0 - 05-01-2026)**.

---

## `code_01_tahoe_intune_guest_appstore_guard.py`
### Architect X-Ray (CIS 2.1.1.1, 2.2.1 | Notes: `[1, 2]`)
- **Threat Blocked:** Disables unauthenticated macOS Guest login and restricts Mac App Store to OS software updates only.
- **Trade-off:** Users cannot self-install App Store apps and must use Company Portal / MDM channels.
- **Async Q&A:** Q: What happens when a user opens the App Store under CIS 2.2.1? A: Displays permission denied while still allowing OS updates. | Q: Latest Intel-supported macOS? A: macOS Tahoe 26.7.5.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_tahoe_guest_and_appstore()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(device_id)` to clear active locks.

---

## `code_02_tahoe_intune_filevault_core_guard.py`
### Architect X-Ray (CIS 2.3.1.1-2.3.1.4 | Notes: `[2]`)
- **Threat Blocked:** Enforces XTS-AES-128 FileVault encryption, zero login bypass attempts, and hides the personal recovery key from users.
- **Trade-off:** Recovery keys must be retrieved centrally via Intune escrow rather than on-screen.
- **Async Q&A:** Q: Why set Defer Force At User Login Max Bypass Attempts to 0? A: Forces immediate FileVault enablement without deferrals. | Q: Recovery key visibility? A: Grayed out.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_tahoe_filevault_core()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(device_id)` to clear active locks.

---

## `code_03_tahoe_intune_filevault_setup_lock_guard.py`
### Architect X-Ray (CIS 2.3.1.5-2.3.2.1 | Notes: `[2, 3]`)
- **Threat Blocked:** Forces FileVault enablement during Setup Assistant, activates Defer enforcement, and prevents users from disabling FileVault.
- **Trade-off:** Troubleshooting scenarios requiring decryption need admin MDM intervention.
- **Async Q&A:** Q: Why must Defer be Enabled for FileVault in Intune? A: Without Defer enabled, the FileVault policy does not trigger at logout/reboot. | Q: Key preventing disable? A: Prevent FileVault From Being Disabled = True.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_tahoe_filevault_setup_lock()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(device_id)` to clear active locks.

---

## `code_04_tahoe_intune_loginwindow_activation_guard.py`
### Architect X-Ray (CIS 2.4.1.1-2.5.1.1 | Notes: `[3]`)
- **Threat Blocked:** Requires typing full username and password at login, blocks Shift-key Login Items suppression, and governs Activation Lock.
- **Trade-off:** Users must type both username and password instead of clicking user avatars.
- **Async Q&A:** Q: How does CIS 2.4.2.1 stop security agent bypass? A: Blocks holding Shift at login to suppress Login Items. | Q: Login prompt? A: Show Full Name = True.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_tahoe_loginwindow_and_activation()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(device_id)` to clear active locks.

---

## `code_05_tahoe_intune_firewall_caching_guard.py`
### Architect X-Ray (CIS 2.6.1.1-2.6.2.2 | Notes: `[3]`)
- **Threat Blocked:** Enables macOS Application Layer Firewall with Stealth Mode and disables P2P Content Caching auto-activation.
- **Trade-off:** Stealth Mode drops ICMP ping probes and disables local P2P update caching.
- **Async Q&A:** Q: What does Enable Stealth Mode block? A: Unsolicited ICMP pings and port scan responses. | Q: Why disable Content Caching auto-activation? A: Prevents Macs from acting as P2P cache nodes on untrusted Wi-Fi.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_tahoe_firewall_and_caching()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(device_id)` to clear active locks.

---

## `code_06_tahoe_intune_sharing_erase_airplay_guard.py`
### Architect X-Ray (CIS 2.7.1, 2.8.1-2.8.28 | Notes: `[4, 6, 7]`)
- **Threat Blocked:** Restricts profile removal passwords and locks Bluetooth, File, Media, Internet, Printer sharing, AirPlay Receiver, and Erase Content.
- **Trade-off:** Pre-existing enabled sharing daemons require a remediation script alongside the restriction profile.
- **Async Q&A:** Q: Why block Allow Erase Content And Settings? A: Stops users from factory-wiping corporate Macs. | Q: AirPlay incoming setting? A: False.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_tahoe_sharing_and_erase_lock()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(device_id)` to clear active locks.

---

## `code_07_tahoe_intune_icloud_suite_lock_guard.py`
### Architect X-Ray (CIS 2.8.7-2.8.39 | Notes: `[4, 5, 6, 7, 8]`)
- **Threat Blocked:** Completely blocks iCloud Photos, Drive, Desktop/Documents, Notes, Mail, Calendar, Contacts, Bookmarks, Freeform, and Keychain sync.
- **Trade-off:** Corporate documents and Keychain credentials remain strictly on local encrypted storage.
- **Async Q&A:** Q: How does CIS 2.8.37 protect Desktop and Documents folders? A: Sets Allow Cloud Desktop And Documents = False. | Q: Keychain sync? A: Disallowed.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_tahoe_icloud_suite_lock()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(device_id)` to clear active locks.

---

## `code_08_tahoe_intune_continuity_airdrop_mirroring_guard.py`
### Architect X-Ray (CIS 2.8.9-2.8.38 | Notes: `[5, 6, 7, 8]`)
- **Threat Blocked:** Disables AirDrop, iPhone Mirroring, Universal Control, Handoff, Apple Watch Auto Unlock, Find My Friends, and iTunes file sharing.
- **Trade-off:** Eliminates cross-device bridges between managed Macs and personal iOS/iPadOS devices.
- **Async Q&A:** Q: Why block iPhone Mirroring and Universal Control? A: Prevents drag-and-drop or clipboard exfiltration to personal devices. | Q: Apple Watch unlock? A: Blocked.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_tahoe_continuity_isolation()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(device_id)` to clear active locks.

---

## `code_09_tahoe_intune_ard_startup_profile_users_guard.py`
### Architect X-Ray (CIS 2.8.13-2.8.26 | Notes: `[5, 6]`)
- **Threat Blocked:** Blocks ARD modification, Startup Disk changes, UI profile installs, device renaming, Game Center, and local user creation.
- **Trade-off:** Users cannot boot from external disks or manually install third-party .mobileconfig files.
- **Async Q&A:** Q: Why block Startup Disk modification? A: Prevents booting an alternate OS to bypass macOS security controls. | Q: Local account creation? A: Blocked.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_tahoe_system_tamper_lock()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(device_id)` to clear active locks.

---

## `code_10_tahoe_intune_autofill_telemetry_touchid_guard.py`
### Architect X-Ray (CIS 2.8.23-2.8.32 | Notes: `[6, 7]`)
- **Threat Blocked:** Disables browser Password AutoFill, diagnostic telemetry, personalized ads, proximity password requests, and governs Touch ID.
- **Trade-off:** Requires an enterprise password manager since native AutoFill is disabled.
- **Async Q&A:** Q: How does CIS 2.8.32 protect Keychain passwords? A: Blocks proximity password sharing requests from nearby Apple devices. | Q: Diagnostic upload? A: False.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_tahoe_autofill_and_telemetry_lock()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(device_id)` to clear active locks.

---
## `code_11_tahoe_intune_ddm_passcode_timer_guard.py`
### Architect X-Ray (CIS 2.9.1.1-2.9.1.5 | Notes: `[8]`)
- **Threat Blocked:** Enforces <=365d passcode age, 0-minute grace period, <=15m auto-lock, >=1 complex char, and >=24 password history via DDM.
- **Trade-off:** Users cannot reuse any of their last 24 passwords and must unlock immediately after screen lock.
- **Async Q&A:** Q: Which engine enforces macOS 26 passcode policies in Intune? A: Declarative Device Management (DDM) Passcode. | Q: Grace period? A: 0 minutes.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_tahoe_ddm_passcode_timers()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(device_id)` to clear active locks.

---

## `code_12_tahoe_intune_ddm_passcode_complexity_guard.py`
### Architect X-Ray (CIS 2.9.1.6-2.9.1.13 | Notes: `[9]`)
- **Threat Blocked:** Enforces >=15-char alphanumeric passcodes, custom ICU Regex dictionary blocks, <=5 failed attempts with >=15m reset, and Change At Next Auth.
- **Trade-off:** Modifying the Intune passcode policy later may re-trigger Change At Next Auth.
- **Async Q&A:** Q: Minimum passcode length in CIS 2.9.1.12? A: 15 characters. | Q: Regex syntax used? A: ICU syntax.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_tahoe_ddm_passcode_complexity()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(device_id)` to clear active locks.

---

## `code_13_tahoe_intune_ddm_software_updates_guard.py`
### Architect X-Ray (CIS 2.10.1.1-2.10.4 | Notes: `[10]`)
- **Threat Blocked:** Enforces DDM Software Update Enforce Latest, AlwaysOn download/OS/security updates, and allows standard users to install updates.
- **Trade-off:** Standard users can trigger OS updates without admin credentials to minimize disruption.
- **Async Q&A:** Q: How often does the Intune Mac Agent check in per Dec 2026 update? A: Every 1 hour (down from 8 hours). | Q: Legacy MDM update status? A: Deprecated.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_tahoe_ddm_software_updates()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(device_id)` to clear active locks.

---

## `code_14_tahoe_intune_bsi_cryptex_rollback_guard.py`
### Architect X-Ray (CIS 2.10.3.1-2.10.3.2 | Notes: `[10]`)
- **Threat Blocked:** Enables Background Security Improvements (BSI) Cryptex zero-day patching and blocks users from rolling back installed security patches.
- **Trade-off:** Users cannot manually remove a Background Security Improvement without admin action.
- **Async Q&A:** Q: What replaced Rapid Security Responses (RSR) in macOS 26.1+? A: Background Security Improvements (BSI) using Cryptex disk images. | Q: Rollback? A: False.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_tahoe_bsi_and_no_rollback()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(device_id)` to clear active locks.

---

## `code_15_tahoe_intune_energy_saver_fvkey_guard.py`
### Architect X-Ray (CIS 2.11.1.1-2.11.1.5 | Notes: `[10, 11]`)
- **Threat Blocked:** Caps display sleep <=10m and system sleep <=15m, disables Wake on LAN/Modem Ring, and purges FileVault keys from RAM on standby.
- **Trade-off:** Destroying the FileVault key on standby mitigates cold-boot RAM attacks at the cost of slightly slower wake.
- **Async Q&A:** Q: How does CIS 2.11.1.5 prevent cold-boot attacks? A: Purges the FileVault encryption key from SMC/RAM on standby. | Q: Wake on LAN? A: False.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_tahoe_energy_saver_and_fvkey()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(device_id)` to clear active locks.

---

## `code_16_tahoe_intune_screensaver_sysext_guard.py`
### Architect X-Ray (CIS 2.11.2.1-2.11.3.1 | Notes: `[11]`)
- **Threat Blocked:** Requires immediate password (0s delay) on screensaver activation and blocks users from approving unapproved System Extensions.
- **Trade-off:** Third-party EDR/VPN system extensions must have their Team IDs pre-approved via MDM.
- **Async Q&A:** Q: How do admins pre-approve valid System Extensions? A: Add Team IDs to Allowed Team Identifiers. | Q: Screensaver password delay? A: 0 seconds.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_tahoe_screensaver_and_sysext()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(device_id)` to clear active locks.

---

## `code_17_tahoe_intune_gatekeeper_xprotect_guard.py`
### Architect X-Ray (CIS 2.12.1.1-2.12.2.1 | Notes: `[11, 12]`)
- **Threat Blocked:** Enforces Gatekeeper assessment, disables XProtect malware sample uploads to Apple, and blocks Finder right-click Open bypasses.
- **Trade-off:** Unsigned internal tools cannot be opened via Finder Control-Click override.
- **Async Q&A:** Q: Why disable XProtect Malware Upload? A: Prevents sensitive internal files flagged as suspicious from uploading to Apple. | Q: Finder override? A: Disabled.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_tahoe_gatekeeper_and_xprotect()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(device_id)` to clear active locks.

---

## `code_18_tahoe_intune_abm_locked_enrollment_psso_guard.py`
### Architect X-Ray (CIS 2.13.1 / Platform SSO | Notes: `[1, 2, 12]`)
- **Threat Blocked:** Enforces ABM Locked enrollment (graying out the '-' profile remove button) and Platform SSO via Secure Enclave or SmartCard during ADE.
- **Trade-off:** Requires Apple Business Manager registration and Intune Company Portal 5.2604.0+.
- **Async Q&A:** Q: What happens to the '-' remove button under CIS 2.13.1? A: Grayed out in Device Management. | Q: Platform SSO keys? A: UserSecureEnclaveKey or SmartCard.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_tahoe_abm_lock_and_psso()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(device_id)` to clear active locks.

---

## `code_19_tahoe_intune_ddm_external_ai_apps_guard.py`
### Architect X-Ray (CIS 2.14.1.1-2.14.2.1.3.1 | Notes: `[12, 13]`)
- **Threat Blocked:** Blocks external AI sign-in/integrations and disables AI Smart Replies, Mail/Safari summaries, and Notes audio transcription via DDM.
- **Trade-off:** Removes generative AI summarization and transcription in Mail, Notes, and Safari.
- **Async Q&A:** Q: Which DDM section blocks third-party AI integrations? A: External Intelligence Settings. | Q: Audio recording in Notes? Still works, only AI transcription is blocked.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_tahoe_external_and_app_ai_lock()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(device_id)` to clear active locks.

---

## `code_20_tahoe_intune_ddm_system_ai_siri_guard.py`
### Architect X-Ray (CIS 2.14.2.2-2.14.3.1 | Notes: `[13]`)
- **Threat Blocked:** Blocks Writing Tools, Image Playground, Genmoji, and Apple Intelligence Reports while enforcing On-Device Dictation and disabling Siri.
- **Trade-off:** Standard offline dictation continues working locally without sending voice data to Apple.
- **Async Q&A:** Q: Why block Apple Intelligence Report? A: Prevents exporting prompt/payload logs that could bypass DLP. | Q: Dictation mode? A: Force On-Device Only.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_tahoe_system_ai_and_siri_lock()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(device_id)` to clear active locks.

---
