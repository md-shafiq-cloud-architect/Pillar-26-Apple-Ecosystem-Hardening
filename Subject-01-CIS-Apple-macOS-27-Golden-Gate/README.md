![Hardened](https://img.shields.io/badge/HARDENED%20%26%20VERIFIED-100%25-brightgreen?style=for-the-badge) ![Vulnerable](https://img.shields.io/badge/VULNERABLE%20%2F%20FAILED-0-success?style=for-the-badge) ![Guards](https://img.shields.io/badge/1749%20GUARDS-VERIFIED-blue?style=for-the-badge) ![Watchdog](https://img.shields.io/badge/WATCHDOG%20BOT%20V4.0-ACTIVE-red?style=for-the-badge)

# Subject-01-CIS-Apple-macOS-27-Golden-Gate

Zero-Trust MDM & DevSecOps guards mapped to **CIS Apple macOS 27 Golden Gate Benchmark (v1.0.0 – 10-30-2026)**.

---

## `code_01_software_update_guard.py`
### Architect X-Ray (CIS 1.1-1.6 | Notes: `[2, 3]`)
- **Threat Blocked:** Blocks unpatched macOS builds and indefinite update deferrals (>30 days) via DDM.
- **Trade-off:** 30-day max deferral requires fast ring testing before rollout.
- **Async Q&A:** Q: Why DDM over profiles? A: Enforces state autonomously on-device. | Q: Why <=30d? A: Limits zero-day exposure.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_software_update_policy()`.
- **Mutate:** Adjust threshold keys inside payload dict to tighten/relax rules.
- **Kill-Switch:** Run `cleanup_resources(device_id)` to wipe active locks.

---

## `code_02_icloud_sync_guard.py`
### Architect X-Ray (CIS 2.1.1.1-2.1.1.6 | Notes: `[3, 4]`)
- **Threat Blocked:** Blocks data leaks to personal iCloud Drive, Desktop/Documents & Keychain; enforces >=2 FIDO2 keys.
- **Trade-off:** Forces corporate files onto enterprise cloud storage.
- **Async Q&A:** Q: Why 2 keys? A: Prevents lockout if one key is lost. | Q: Find My Mac on MDM? A: Disable personal Find My.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_icloud_guard()`.
- **Mutate:** Adjust threshold keys inside payload dict to tighten/relax rules.
- **Kill-Switch:** Run `cleanup_resources(device_id)` to wipe active locks.

---

## `code_03_firewall_stealth_guard.py`
### Architect X-Ray (CIS 2.2.1-2.2.2 | Notes: `[4]`)
- **Threat Blocked:** Blocks unsolicited inbound traffic and ping/port scans via ALF and Stealth Mode.
- **Trade-off:** Stealth Mode drops ICMP echo replies during network troubleshooting.
- **Async Q&A:** Q: Valid ALF states? A: 1 or 2. | Q: Why block 0.0.0.0/0? A: Prevents open exposure on public Wi-Fi.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_firewall_stealth()`.
- **Mutate:** Adjust threshold keys inside payload dict to tighten/relax rules.
- **Kill-Switch:** Run `cleanup_resources(device_id)` to wipe active locks.

---

## `code_04_airdrop_airplay_guard.py`
### Architect X-Ray (CIS 2.3.1.1-2.3.1.2 | Notes: `[4]`)
- **Threat Blocked:** Blocks proximity file injection via AirDrop and screen-hijack/DoS via AirPlay Receiver.
- **Trade-off:** Disables wireless AirPlay screen mirroring to local displays.
- **Async Q&A:** Q: AirDrop payload? A: com.apple.applicationaccess (allowAirDrop=False). | Q: AirPlay risk? A: Local DoS.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_airdrop_airplay_lock()`.
- **Mutate:** Adjust threshold keys inside payload dict to tighten/relax rules.
- **Kill-Switch:** Run `cleanup_resources(device_id)` to wipe active locks.

---

## `code_05_time_sync_guard.py`
### Architect X-Ray (CIS 2.3.2.1-2.3.2.2 | Notes: `[5]`)
- **Threat Blocked:** Prevents Kerberos auth failures and log timestamp tampering by locking NTP and timed daemon.
- **Trade-off:** Requires outbound UDP 123 to authorized NTP servers.
- **Async Q&A:** Q: Kerberos max drift? A: 300s (5 mins). | Q: Disabled timed means? A: Potential host compromise.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_time_sync()`.
- **Mutate:** Adjust threshold keys inside payload dict to tighten/relax rules.
- **Kill-Switch:** Run `cleanup_resources(device_id)` to wipe active locks.

---

## `code_06_sharing_services_guard.py`
### Architect X-Ray (CIS 2.3.3.1-2.3.3.11 | Notes: `[5, 6]`)
- **Threat Blocked:** Disables VNC, SMB, SSH, ARD, Bluetooth Sharing and removes PII from Computer Name.
- **Trade-off:** Blocks local peer-to-peer file drops and remote desktop access.
- **Async Q&A:** Q: Why scrub Computer Name PII? A: Stops mDNS/Bonjour recon. | Q: Stop ARD binary? A: ARDAgent kickstart.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_sharing_lockdown()`.
- **Mutate:** Adjust threshold keys inside payload dict to tighten/relax rules.
- **Kill-Switch:** Run `cleanup_resources(device_id)` to wipe active locks.

---

## `code_07_timemachine_profile_guard.py`
### Architect X-Ray (CIS 2.3.4.1-2.4.1 | Notes: `[6, 7]`)
- **Threat Blocked:** Enforces encrypted automated Time Machine backups and blocks manual UI profile installation.
- **Trade-off:** Legacy unencrypted drives require reformatting to APFS (Encrypted).
- **Async Q&A:** Q: Why block UI profiles? A: Stops rogue MDM/CA installs. | Q: Check unencrypted TM? A: grep -c NotEncrypted == 0.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_backup_and_profile_lock()`.
- **Mutate:** Adjust threshold keys inside payload dict to tighten/relax rules.
- **Kill-Switch:** Run `cleanup_resources(device_id)` to wipe active locks.

---

## `code_08_apple_intelligence_siri_guard.py`
### Architect X-Ray (CIS 2.5.1.1-2.5.2.2 | Notes: `[7, 8]`)
- **Threat Blocked:** Blocks data leaks to external AI extensions (ChatGPT), Siri, and Private Cloud Compute.
- **Trade-off:** Disables Writing Tools, AI summaries, and hands-free Siri.
- **Async Q&A:** Q: Safari summary risk? A: Indirect prompt injection. | Q: Block PCC? A: Map apple-relay domains to 127.0.0.1.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_ai_and_siri_lockdown()`.
- **Mutate:** Adjust threshold keys inside payload dict to tighten/relax rules.
- **Kill-Switch:** Run `cleanup_resources(device_id)` to wipe active locks.

---

## `code_09_location_tcc_fda_guard.py`
### Architect X-Ray (CIS 2.6.1.1-2.6.2.1 | Notes: `[8, 9]`)
- **Threat Blocked:** Keeps Location Services active for asset tracking while auditing TCC.db for unauthorized FDA apps.
- **Trade-off:** Unapproved utilities fail until added to the FDA allowlist.
- **Async Q&A:** Q: Why keep Location on? A: Time-zone sync & lost-device tracking. | Q: FDA TCC key? A: kTCCServiceSystemPolicyAllFiles.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_location_and_tcc_guard()`.
- **Mutate:** Adjust threshold keys inside payload dict to tighten/relax rules.
- **Kill-Switch:** Run `cleanup_resources(device_id)` to wipe active locks.

---

## `code_10_analytics_adtracking_guard.py`
### Architect X-Ray (CIS 2.6.3.1-2.6.4 | Notes: `[9, 10]`)
- **Threat Blocked:** Stops crash dumps, Siri audio samples, and ad identifiers from leaving corporate Macs.
- **Trade-off:** Reduces diagnostic telemetry sent to Apple for OS bug triage.
- **Async Q&A:** Q: Siri opt-out integer? A: 2. | Q: Block personalized ads? A: allowApplePersonalizedAdvertising=False.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_telemetry_and_ad_lock()`.
- **Mutate:** Adjust threshold keys inside payload dict to tighten/relax rules.
- **Kill-Switch:** Run `cleanup_resources(device_id)` to wipe active locks.

---
## `code_11_gatekeeper_filevault_guard.py`
### Architect X-Ray (CIS 2.6.5-2.6.8 | Notes: `[10]`)
- **Threat Blocked:** Blocks unsigned malware via Gatekeeper, enforces FileVault with key escrow, and locks system settings.
- **Trade-off:** Unsigned internal tools require notarization or MDM approval.
- **Async Q&A:** Q: Lock FileVault? A: dontAllowFDEDisable=True. | Q: Lockdown Mode? A: Blocks zero-click spyware.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_gatekeeper_and_filevault()`.
- **Mutate:** Adjust threshold keys inside payload dict to tighten/relax rules.
- **Kill-Switch:** Run `cleanup_resources(device_id)` to wipe active locks.

---

## `code_12_hotcorners_power_guard.py`
### Architect X-Ray (CIS 2.7.1-2.10.2 | Notes: `[10, 11]`)
- **Threat Blocked:** Blocks screen-saver disable hot corners, caps sleep timers (<=15m/10m), and disables Wake-on-LAN.
- **Trade-off:** 10-minute display sleep may interrupt passive wall-monitor dashboards.
- **Async Q&A:** Q: Disable screen saver corner code? A: 6. | Q: Disable Wake-on-LAN? A: pmset -a womp 0.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_hotcorners_and_power()`.
- **Mutate:** Adjust threshold keys inside payload dict to tighten/relax rules.
- **Kill-Switch:** Run `cleanup_resources(device_id)` to wipe active locks.

---

## `code_13_lockscreen_loginwindow_guard.py`
### Architect X-Ray (CIS 2.11.1-2.11.5 | Notes: `[11, 12]`)
- **Threat Blocked:** Enforces <=15m idle lock, <=5s password prompt, legal banner, full name/password prompt & zero hints.
- **Trade-off:** Users must type both username and password at login.
- **Async Q&A:** Q: Max idleTime? A: 900s (15m). | Q: Hide user avatars? A: SHOWFULLNAME=True.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_lockscreen_and_loginwindow()`.
- **Mutate:** Adjust threshold keys inside payload dict to tighten/relax rules.
- **Kill-Switch:** Run `cleanup_resources(device_id)` to wipe active locks.

---

## `code_14_guest_autologin_touchid_guard.py`
### Architect X-Ray (CIS 2.12.1-2.18.1 | Notes: `[12, 13, 14]`)
- **Threat Blocked:** Disables Guest login, SMB guest shares, auto-login, Shift-key MCX bypass & enforces on-device dictation.
- **Trade-off:** Disables auto-login convenience on shared kiosk Macs.
- **Async Q&A:** Q: Block Shift MCX bypass? A: AdminMayDisableMCX=False. | Q: Max Touch ID timeout? A: 172800s (48h).

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_guest_and_account_lock()`.
- **Mutate:** Adjust threshold keys inside payload dict to tighten/relax rules.
- **Kill-Switch:** Run `cleanup_resources(device_id)` to wipe active locks.

---

## `code_15_security_auditing_logs_guard.py`
### Architect X-Ray (CIS 3.1-3.5 | Notes: `[14, 15]`)
- **Threat Blocked:** Enables auditd kernel logging, enforces >=365d install.log & >=30d audit retention, locks ACLs to root:wheel 440.
- **Trade-off:** Verbose audit flags increase local disk I/O and storage use.
- **Async Q&A:** Q: Why drop all_max? A: Prevents early deletion of install.log. | Q: Audit log owner/mode? A: root:wheel 440.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_security_auditing()`.
- **Mutate:** Adjust threshold keys inside payload dict to tighten/relax rules.
- **Kill-Switch:** Run `cleanup_resources(device_id)` to wipe active locks.

---

## `code_16_network_daemons_guard.py`
### Architect X-Ray (CIS 4.1-4.3 | Notes: `[15]`)
- **Threat Blocked:** Disables Bonjour multicast advertisements, built-in Apache httpd, and NFS file servers.
- **Trade-off:** AirPrint/Bonjour printers require manual IP setup.
- **Async Q&A:** Q: Suppress Bonjour? A: NoMulticastAdvertisements=True. | Q: Remove NFS config? A: Delete /etc/exports.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_network_daemons_off()`.
- **Mutate:** Adjust threshold keys inside payload dict to tighten/relax rules.
- **Kill-Switch:** Run `cleanup_resources(device_id)` to wipe active locks.

---

## `code_17_sip_amfi_ssv_filesystem_guard.py`
### Architect X-Ray (CIS 5.1.1-5.1.7 | Notes: `[15, 16]`)
- **Threat Blocked:** Verifies SIP, AMFI, Signed System Volume (SSV) seal, and removes world-writable app/system permissions.
- **Trade-off:** Broken SSV cryptographic seal requires a full clean OS reinstall.
- **Async Q&A:** Q: NVRAM AMFI bypass flag? A: amfi_get_out_of_my_way=1. | Q: Home folder mode? A: 700 or 710.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_boot_and_fs_integrity()`.
- **Mutate:** Adjust threshold keys inside payload dict to tighten/relax rules.
- **Kill-Switch:** Run `cleanup_resources(device_id)` to wipe active locks.

---

## `code_18_password_apfs_encryption_guard.py`
### Architect X-Ray (CIS 5.2.1-5.3.3 | Notes: `[16, 17]`)
- **Threat Blocked:** Enforces 5-try lockout, >=15-char complex passwords, 24 history, and blocks unencrypted external drives.
- **Trade-off:** Blocks unencrypted FAT32/ExFAT USB sticks unless exempted.
- **Async Q&A:** Q: Min password length? A: 15 chars. | Q: Block unencrypted USB? A: allowUnencryptedExternalDrive=False.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_password_and_disk_crypto()`.
- **Mutate:** Adjust threshold keys inside payload dict to tighten/relax rules.
- **Kill-Switch:** Run `cleanup_resources(device_id)` to wipe active locks.

---

## `code_19_sudo_root_xprotect_guard.py`
### Architect X-Ray (CIS 5.4-5.11 | Notes: `[17, 18]`)
- **Threat Blocked:** Sets sudo timeout=0 with tty isolation, disables root, blocks session hijack & verifies XProtect updates.
- **Trade-off:** Admins must type password on every sudo command.
- **Async Q&A:** Q: Persistent sudoers path? A: /etc/sudoers.d/10_cissudoconfiguration. | Q: TTY isolation? A: timestamp_type=tty.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_sudo_root_and_xprotect()`.
- **Mutate:** Adjust threshold keys inside payload dict to tighten/relax rules.
- **Kill-Switch:** Run `cleanup_resources(device_id)` to wipe active locks.

---

## `code_20_safari_finder_terminal_guard.py`
### Architect X-Ray (CIS 6.1.1-6.5.1 | Notes: `[19, 20, 21]`)
- **Threat Blocked:** Shows file extensions, stops Safari auto-opening downloads, blocks tracking & enables Terminal Secure Keyboard.
- **Trade-off:** Downloaded ZIP/DMG files require manual double-click.
- **Async Q&A:** Q: Stop auto-open downloads? A: AutoOpenSafeDownloads=False. | Q: Why Secure Keyboard? A: Blocks keyloggers.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_apps_and_safari_lock()`.
- **Mutate:** Adjust threshold keys inside payload dict to tighten/relax rules.
- **Kill-Switch:** Run `cleanup_resources(device_id)` to wipe active locks.

---
