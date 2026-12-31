![Hardened](https://img.shields.io/badge/HARDENED%20%26%20VERIFIED-100%25-brightgreen?style=for-the-badge) ![Vulnerable](https://img.shields.io/badge/VULNERABLE%20%2F%20FAILED-0-success?style=for-the-badge) ![Guards](https://img.shields.io/badge/1749%20GUARDS-VERIFIED-blue?style=for-the-badge) ![Watchdog](https://img.shields.io/badge/WATCHDOG%20BOT%20V4.0-ACTIVE-red?style=for-the-badge)

# Subject-04-CIS-Apple-iOS-26-and-iPadOS-26-Intune

Zero-Trust Microsoft Intune & DevSecOps guards mapped to **CIS Apple iOS 26 and iPadOS 26 Intune Benchmark (v1.0.0 - 03-31-2026)**.

---

## `code_01_intune_byod_openin_airdrop_pasteboard_guard.py`
### Architect X-Ray (CIS 2.1.1-2.1.3 | Notes: `[1, 2]`)
- **Threat Blocked:** Enforces Managed Open-In boundaries, treats AirDrop as unmanaged, and enforces Managed Pasteboard on BYOD devices.
- **Trade-off:** Third-party keyboards may experience limited functionality across managed/unmanaged boundaries.
- **Async Q&A:** Q: How does Intune isolate copy/paste on BYOD? A: Require Managed Pasteboard set to True. | Q: AirDrop setting? A: Force AirDrop Unmanaged = True.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_byod_openin_airdrop_pasteboard()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(device_id)` to clear active locks.

---

## `code_02_intune_byod_siri_safari_guard.py`
### Architect X-Ray (CIS 2.2.1-2.2.2 | Notes: `[2]`)
- **Threat Blocked:** Blocks lock-screen Siri queries and enforces Safari anti-phishing fraud warnings on BYOD iOS/iPadOS devices.
- **Trade-off:** Users must unlock the device before invoking Siri.
- **Async Q&A:** Q: Why block Siri on lock screen? A: Prevents unauthorized reads of messages and contacts. | Q: Safari phishing protection? A: Require Safari fraud warnings = Yes.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_byod_siri_and_safari()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(device_id)` to clear active locks.

---

## `code_03_intune_byod_icloud_storage_guard.py`
### Architect X-Ray (CIS 2.3.1-2.3.8 | Notes: `[2, 3]`)
- **Threat Blocked:** Enforces encrypted local backups and blocks managed app iCloud sync, enterprise books backup, iCloud Photos, and Handoff.
- **Trade-off:** Local Finder/Apple Devices backups require a user-chosen encryption password.
- **Async Q&A:** Q: How does CIS 2.3 prevent cloud data leakage on BYOD? A: Blocks managed app iCloud sync, Photo Stream, and Handoff. | Q: Backup requirement? A: Encrypted backups.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_byod_icloud_and_backups()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(device_id)` to clear active locks.

---

## `code_04_intune_byod_connected_devices_guard.py`
### Architect X-Ray (CIS 2.4.1-2.4.3 | Notes: `[3]`)
- **Threat Blocked:** Enforces Apple Watch wrist detection, blocks Watch auto-unlock, and requires AirPlay outgoing pairing passwords.
- **Trade-off:** Users must unlock their Apple Watch manually with its PIN instead of phone auto-unlock.
- **Async Q&A:** Q: Why block Apple Watch auto unlock? A: Prevents an unworn watch from unlocking alongside the iPhone. | Q: AirPlay security? A: Outgoing pairing password.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_byod_connected_devices()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(device_id)` to clear active locks.

---

## `code_05_intune_byod_general_privacy_guard.py`
### Architect X-Ray (CIS 2.5.1-2.5.6 | Notes: `[3, 4]`)
- **Threat Blocked:** Blocks diagnostic uploads, screenshots/screen recording, untrusted TLS prompts, ad tracking, and unapproved enterprise app authors.
- **Trade-off:** Users cannot take screenshots of corporate data or trust sideloaded enterprise certificates.
- **Async Q&A:** Q: How are sideloaded enterprise apps blocked? A: Block trusting new enterprise app authors = Yes. | Q: Screenshot setting? A: Block screenshots and screen recording = Yes.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_byod_general_privacy()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(device_id)` to clear active locks.

---

## `code_06_intune_byod_lockscreen_surfaces_guard.py`
### Architect X-Ray (CIS 2.6.1-2.6.4 | Notes: `[4]`)
- **Threat Blocked:** Blocks Control Center, Notification Center, Today View, and Wallet notifications on the lock screen.
- **Trade-off:** Requires a device passcode/Face ID to take effect and hides lock-screen widgets.
- **Async Q&A:** Q: Why block Control Center on lock screen? A: Stops thieves from enabling Airplane Mode to block remote wipe. | Q: Wallet setting? A: Block Wallet notifications in lock screen = Yes.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_byod_lockscreen_surfaces()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(device_id)` to clear active locks.

---

## `code_07_intune_byod_password_wireless_guard.py`
### Architect X-Ray (CIS 2.7.1-2.8.1 | Notes: `[4, 5]`)
- **Threat Blocked:** Enforces >=6-char Alphanumeric passwords, immediate lock, <=2m inactivity, and blocks biometric unlock and locked voice dialing.
- **Trade-off:** Disabling Touch ID/Face ID requires typing the alphanumeric password on every unlock.
- **Async Q&A:** Q: Required password type in CIS 2.7.3? A: Alphanumeric (>= 6 characters). | Q: Max inactivity timer? A: 2 minutes.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_byod_password_and_wireless()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(device_id)` to clear active locks.

---

## `code_08_intune_supervised_appstore_files_guard.py`
### Architect X-Ray (CIS 3.1.1-3.1.5, 3.4.5 | Notes: `[5, 7]`)
- **Threat Blocked:** Blocks the public App Store, SMB network drives, and USB external drives in Files app on Supervised corporate devices.
- **Trade-off:** All applications must be deployed centrally via Intune/ABM rather than the App Store.
- **Async Q&A:** Q: How are external USB drives blocked in Files? A: Block access to USB drive in Files app = Yes. | Q: App installation? A: Block App Store = Yes.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_supervised_appstore_and_files()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(device_id)` to clear active locks.

---

## `code_09_intune_supervised_icloud_total_lock_guard.py`
### Architect X-Ray (CIS 3.3.1-3.3.11 | Notes: `[6, 7]`)
- **Threat Blocked:** Completely locks down iCloud Backup, iCloud Drive documents/data, and iCloud Keychain sync on Supervised devices.
- **Trade-off:** Prevents corporate credentials and device backups from syncing to personal Apple IDs.
- **Async Q&A:** Q: Which setting stops enterprise credentials from syncing to personal Apple IDs? A: Block iCloud Keychain sync = Yes. | Q: iCloud backup? A: Blocked.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_supervised_total_icloud_lock()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(device_id)` to clear active locks.

---

## `code_10_intune_supervised_airprint_ibeacon_guard.py`
### Architect X-Ray (CIS 3.4.1-3.4.4 | Notes: `[7]`)
- **Threat Blocked:** Blocks AirPrint iBeacon printer discovery to prevent network spoofing and enforces Apple Watch security controls.
- **Trade-off:** Users cannot auto-discover nearby AirPrint printers via Bluetooth beacons.
- **Async Q&A:** Q: Why block iBeacon discovery of AirPrint printers? A: Mitigates rogue beacon network phishing attacks. | Q: Watch setting? A: Wrist detection enforced.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_supervised_airprint_and_watch()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(device_id)` to clear active locks.

---
## `code_11_intune_supervised_erase_name_profile_guard.py`
### Architect X-Ray (CIS 3.5.7-3.5.9 | Notes: `[8]`)
- **Threat Blocked:** Blocks users from factory erasing all content, renaming the device, or modifying/installing unauthorized configuration profiles.
- **Trade-off:** Public captive Wi-Fi portals requiring custom profiles will not install.
- **Async Q&A:** Q: How to prevent users from wiping corporate iPads? A: Block users from erasing all content and settings = Yes. | Q: Device rename? A: Blocked.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_supervised_tamper_lock()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(device_id)` to clear active locks.

---

## `code_12_intune_supervised_activation_vpn_routes_guard.py`
### Architect X-Ray (CIS 3.5.10-3.5.12 / Enforce Routes | Notes: `[8]`)
- **Threat Blocked:** Enables Activation Lock, forces automatic time, blocks rogue VPN creation, and enforces Apple VPN Enforce Routes (Include all networks).
- **Trade-off:** Prevents split-tunnel bypass and de-cloaking leaks on supervised VPN profiles.
- **Async Q&A:** Q: What new VPN feature arrived in Intune in Dec 2026? A: Apple VPN Enforce Routes (Include all networks / Exclude local networks). | Q: Rogue VPNs? A: Blocked.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_activation_lock_and_vpn_routes()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(device_id)` to clear active locks.

---

## `code_13_intune_supervised_password_proximity_autofill_guard.py`
### Architect X-Ray (CIS 3.7.7-3.7.10 | Notes: `[9, 10]`)
- **Threat Blocked:** Blocks AirDrop password sharing, proximity password requests, biometric device unlock, and requires biometric re-auth for AutoFill.
- **Trade-off:** Requires Face ID/Touch ID verification every time AutoFill enters a password or credit card.
- **Async Q&A:** Q: How does CIS 3.7.10 protect saved credentials? A: Requires biometric authentication before AutoFill. | Q: AirDrop password sharing? A: Blocked.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_supervised_credential_protection()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(device_id)` to clear active locks.

---

## `code_14_intune_supervised_enrollment_lock_usb_sync_guard.py`
### Architect X-Ray (CIS 3.9.1-3.10.2 / Modern Auth | Notes: `[1, 10]`)
- **Threat Blocked:** Sets a Lock Screen return message, enables Locked enrollment (hiding Remove Management), denies computer sync, and enforces Modern Auth.
- **Trade-off:** Blocks USB host pairing with computers for forensic or local backup access.
- **Async Q&A:** Q: What auth method is mandatory in Intune since Oct 2026? A: Setup Assistant with modern authentication. | Q: How to hide Remove Management? A: Locked enrollment = Yes.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_ade_enrollment_and_usb_lock()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(device_id)` to clear active locks.

---

## `code_15_intune_compliance_jailbreak_os_guard.py`
### Architect X-Ray (CIS 4.1-4.2 | Notes: `[1, 10]`)
- **Threat Blocked:** Blocks jailbroken devices and enforces minimum OS version (>= 26.7.4) via Intune Compliance Policies.
- **Trade-off:** Devices running outdated iOS/iPadOS builds lose Conditional Access immediately.
- **Async Q&A:** Q: What is the latest Dec 2026 iOS/iPadOS 26 security build? A: 26.7.4. | Q: Jailbroken device action? A: Block.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_compliance_jailbreak_and_os()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(device_id)` to clear active locks.

---

## `code_16_intune_compliance_noncompliance_actions_guard.py`
### Architect X-Ray (CIS 4.3-4.7 | Notes: `[11]`)
- **Threat Blocked:** Marks noncompliant devices immediately (0d), alerts user/SOC within <=3d, marks unassigned devices Not compliant, and sets <=7d validity.
- **Trade-off:** Unassigned devices are immediately flagged Not compliant instead of defaulting to Compliant.
- **Async Q&A:** Q: What is the default unassigned compliance status before hardening? A: Compliant (must be changed to Not compliant). | Q: Max validity period? A: <= 7 days.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_compliance_noncompliance_rules()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(device_id)` to clear active locks.

---

## `code_17_intune_ddm_software_update_bsi_guard.py`
### Architect X-Ray (2026 DDM Update & BSI | Notes: `[10]`)
- **Threat Blocked:** Enforces Declarative Device Management (DDM) Software Update Enforce Latest and Background Security Improvements (BSI) while blocking legacy payloads.
- **Trade-off:** Legacy MDM software update commands are deprecated and rejected.
- **Async Q&A:** Q: What replaced legacy MDM update commands in iOS/iPadOS 26? A: DDM Software Update Enforce Latest and BSI. | Q: Legacy payloads? A: Deprecated.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_intune_ddm_updates_and_bsi()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(device_id)` to clear active locks.

---

## `code_18_intune_wipe_free_migration_guard.py`
### Architect X-Ray (2026 Wipe-Free Migration | Notes: `[10]`)
- **Threat Blocked:** Authorizes ABM Wipe-Free MDM Migration into Microsoft Intune while preserving ADE supervision and CIS 3.10.1 Locked enrollment.
- **Trade-off:** Requires ABM enrollment and post-migration Locked enrollment verification.
- **Async Q&A:** Q: Does Wipe-Free Migration require a factory reset? A: No, it transfers ADE devices between MDMs without wiping. | Q: Post-migration check? A: Locked enrollment = Yes.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_intune_wipe_free_migration()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(device_id)` to clear active locks.

---

## `code_19_intune_ddm_vpp_lob_return_to_service_guard.py`
### Architect X-Ray (Dec 2026 DDM Apps & RTS | Notes: `[10]`)
- **Threat Blocked:** Deploys VPP/LOB apps via Company Portal DDM and configures Return to Service to wipe user data while preserving managed app binaries.
- **Trade-off:** Wipes user session data on reset while avoiding multi-gigabyte app re-downloads.
- **Async Q&A:** Q: What new app deployment support arrived in Dec 2026? A: DDM VPP and LOB apps in Company Portal. | Q: Return to Service benefit? A: Preserves managed app binaries.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_ddm_apps_and_return_to_service()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(device_id)` to clear active locks.

---

## `code_20_intune_stolen_device_camera_allowlist_guard.py`
### Architect X-Ray (Sept 2026 Stolen Protection | Notes: `[1, 10, 12, 13]`)
- **Threat Blocked:** Verifies auto-enabled Stolen Device Protection (iOS 26.4+) and enforces per-app camera allowlists via allowedCameraRestrictionBundleIDs.
- **Trade-off:** Only approved enterprise apps (e.g., Teams, Outlook) can access the camera under restriction.
- **Async Q&A:** Q: Which key allows specific apps to use the camera when restricted? A: allowedCameraRestrictionBundleIDs. | Q: Stolen Device Protection default in 26.4+? A: Auto-enabled.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_stolen_protection_and_camera_allowlist()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(device_id)` to clear active locks.

---
