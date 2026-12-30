# Pillar-26-Apple-Ecosystem-Hardening — MASTER INDEX

| Subject | Code File | Linked Notes | CIS Controls | Guard Function |
| :--- | :--- | :--- | :--- | :--- |
| `Subject-01-CIS-Apple-macOS-27-Golden-Gate` | code_01_software_update_guard.py | `[2, 3]` | `CIS 1.1-1.6` | `enforce_software_update_policy()` |
| `Subject-01-CIS-Apple-macOS-27-Golden-Gate` | code_02_icloud_sync_guard.py | `[3, 4]` | `CIS 2.1.1.1-2.1.1.6` | `enforce_icloud_guard()` |
| `Subject-01-CIS-Apple-macOS-27-Golden-Gate` | code_03_firewall_stealth_guard.py | `[4]` | `CIS 2.2.1-2.2.2` | `enforce_firewall_stealth()` |
| `Subject-01-CIS-Apple-macOS-27-Golden-Gate` | code_04_airdrop_airplay_guard.py | `[4]` | `CIS 2.3.1.1-2.3.1.2` | `enforce_airdrop_airplay_lock()` |
| `Subject-01-CIS-Apple-macOS-27-Golden-Gate` | code_05_time_sync_guard.py | `[5]` | `CIS 2.3.2.1-2.3.2.2` | `enforce_time_sync()` |
| `Subject-01-CIS-Apple-macOS-27-Golden-Gate` | code_06_sharing_services_guard.py | `[5, 6]` | `CIS 2.3.3.1-2.3.3.11` | `enforce_sharing_lockdown()` |
| `Subject-01-CIS-Apple-macOS-27-Golden-Gate` | code_07_timemachine_profile_guard.py | `[6, 7]` | `CIS 2.3.4.1-2.4.1` | `enforce_backup_and_profile_lock()` |
| `Subject-01-CIS-Apple-macOS-27-Golden-Gate` | code_08_apple_intelligence_siri_guard.py | `[7, 8]` | `CIS 2.5.1.1-2.5.2.2` | `enforce_ai_and_siri_lockdown()` |
| `Subject-01-CIS-Apple-macOS-27-Golden-Gate` | code_09_location_tcc_fda_guard.py | `[8, 9]` | `CIS 2.6.1.1-2.6.2.1` | `enforce_location_and_tcc_guard()` |
| `Subject-01-CIS-Apple-macOS-27-Golden-Gate` | code_10_analytics_adtracking_guard.py | `[9, 10]` | `CIS 2.6.3.1-2.6.4` | `enforce_telemetry_and_ad_lock()` |
| `Subject-01-CIS-Apple-macOS-27-Golden-Gate` | code_11_gatekeeper_filevault_guard.py | `[10]` | `CIS 2.6.5-2.6.8` | `enforce_gatekeeper_and_filevault()` |
| `Subject-01-CIS-Apple-macOS-27-Golden-Gate` | code_12_hotcorners_power_guard.py | `[10, 11]` | `CIS 2.7.1-2.10.2` | `enforce_hotcorners_and_power()` |
| `Subject-01-CIS-Apple-macOS-27-Golden-Gate` | code_13_lockscreen_loginwindow_guard.py | `[11, 12]` | `CIS 2.11.1-2.11.5` | `enforce_lockscreen_and_loginwindow()` |
| `Subject-01-CIS-Apple-macOS-27-Golden-Gate` | code_14_guest_autologin_touchid_guard.py | `[12, 13, 14]` | `CIS 2.12.1-2.18.1` | `enforce_guest_and_account_lock()` |
| `Subject-01-CIS-Apple-macOS-27-Golden-Gate` | code_15_security_auditing_logs_guard.py | `[14, 15]` | `CIS 3.1-3.5` | `enforce_security_auditing()` |
| `Subject-01-CIS-Apple-macOS-27-Golden-Gate` | code_16_network_daemons_guard.py | `[15]` | `CIS 4.1-4.3` | `enforce_network_daemons_off()` |
| `Subject-01-CIS-Apple-macOS-27-Golden-Gate` | code_17_sip_amfi_ssv_filesystem_guard.py | `[15, 16]` | `CIS 5.1.1-5.1.7` | `enforce_boot_and_fs_integrity()` |
| `Subject-01-CIS-Apple-macOS-27-Golden-Gate` | code_18_password_apfs_encryption_guard.py | `[16, 17]` | `CIS 5.2.1-5.3.3` | `enforce_password_and_disk_crypto()` |
| `Subject-01-CIS-Apple-macOS-27-Golden-Gate` | code_19_sudo_root_xprotect_guard.py | `[17, 18]` | `CIS 5.4-5.11` | `enforce_sudo_root_and_xprotect()` |
| `Subject-01-CIS-Apple-macOS-27-Golden-Gate` | code_20_safari_finder_terminal_guard.py | `[19, 20, 21]` | `CIS 6.1.1-6.5.1` | `enforce_apps_and_safari_lock()` |
| `Subject-02-CIS-Apple-iPadOS-26` | [`code_01_byod_enrollment_consent_guard.py`](./Subject-02-CIS-Apple-iPadOS-26/code_01_byod_enrollment_consent_guard.py) | `[1, 2]` | `CIS 2.1.1-2.1.2` | `enforce_byod_enrollment_consent()` |
| `Subject-02-CIS-Apple-iPadOS-26` | [`code_02_byod_siri_icloud_backup_guard.py`](./Subject-02-CIS-Apple-iPadOS-26/code_02_byod_siri_icloud_backup_guard.py) | `[2]` | `CIS 2.2.1.1-2.2.1.3` | `enforce_siri_icloud_and_backups()` |
| `Subject-02-CIS-Apple-iPadOS-26` | [`code_03_byod_tls_time_ads_guard.py`](./Subject-02-CIS-Apple-iPadOS-26/code_03_byod_tls_time_ads_guard.py) | `[2]` | `CIS 2.2.1.4-2.2.1.6` | `enforce_tls_time_and_ads()` |
| `Subject-02-CIS-Apple-iPadOS-26` | [`code_04_byod_managed_openin_airdrop_guard.py`](./Subject-02-CIS-Apple-iPadOS-26/code_04_byod_managed_openin_airdrop_guard.py) | `[2, 3]` | `CIS 2.2.1.7-2.2.1.9` | `enforce_managed_openin_and_airdrop()` |
| `Subject-02-CIS-Apple-iPadOS-26` | [`code_05_byod_handoff_watch_lockscreen_guard.py`](./Subject-02-CIS-Apple-iPadOS-26/code_05_byod_handoff_watch_lockscreen_guard.py) | `[3]` | `CIS 2.2.1.10-2.2.1.14` | `enforce_lockscreen_and_handoff_guard()` |
| `Subject-02-CIS-Apple-iPadOS-26` | [`code_06_byod_safari_domains_guard.py`](./Subject-02-CIS-Apple-iPadOS-26/code_06_byod_safari_domains_guard.py) | `[2, 3]` | `CIS 2.2.2.1-2.3.1` | `enforce_safari_and_managed_domains()` |
| `Subject-02-CIS-Apple-iPadOS-26` | [`code_07_byod_passcode_policy_guard.py`](./Subject-02-CIS-Apple-iPadOS-26/code_07_byod_passcode_policy_guard.py) | `[3, 4]` | `CIS 2.4.1-2.4.6` | `enforce_ipados_passcode_policy()` |
| `Subject-02-CIS-Apple-iPadOS-26` | [`code_08_byod_wifi_vpn_ddm_guard.py`](./Subject-02-CIS-Apple-iPadOS-26/code_08_byod_wifi_vpn_ddm_guard.py) | `[4]` | `CIS 2.5.1, 2.6.1, DDM` | `enforce_wifi_vpn_and_ddm()` |
| `Subject-02-CIS-Apple-iPadOS-26` | [`code_09_byod_mail_notifications_guard.py`](./Subject-02-CIS-Apple-iPadOS-26/code_09_byod_mail_notifications_guard.py) | `[4, 5]` | `CIS 2.7.1-2.8.1` | `enforce_mail_and_notifications()` |
| `Subject-02-CIS-Apple-iPadOS-26` | [`code_10_byod_apple_intelligence_pcc_guard.py`](./Subject-02-CIS-Apple-iPadOS-26/code_10_byod_apple_intelligence_pcc_guard.py) | `[5]` | `CIS 2.9.1-3.1.1` | `enforce_ipados_ai_and_pcc_lock()` |
| `Subject-02-CIS-Apple-iPadOS-26` | [`code_01_byod_enrollment_consent_guard.py`](./Subject-02-CIS-Apple-iPadOS-26/code_01_byod_enrollment_consent_guard.py) | `[1, 2]` | `CIS 2.1.1-2.1.2` | `enforce_byod_enrollment_consent()` |
| `Subject-02-CIS-Apple-iPadOS-26` | [`code_02_byod_siri_icloud_backup_guard.py`](./Subject-02-CIS-Apple-iPadOS-26/code_02_byod_siri_icloud_backup_guard.py) | `[2]` | `CIS 2.2.1.1-2.2.1.3` | `enforce_siri_icloud_and_backups()` |
| `Subject-02-CIS-Apple-iPadOS-26` | [`code_03_byod_tls_time_ads_guard.py`](./Subject-02-CIS-Apple-iPadOS-26/code_03_byod_tls_time_ads_guard.py) | `[2]` | `CIS 2.2.1.4-2.2.1.6` | `enforce_tls_time_and_ads()` |
| `Subject-02-CIS-Apple-iPadOS-26` | [`code_04_byod_managed_openin_airdrop_guard.py`](./Subject-02-CIS-Apple-iPadOS-26/code_04_byod_managed_openin_airdrop_guard.py) | `[2, 3]` | `CIS 2.2.1.7-2.2.1.9` | `enforce_managed_openin_and_airdrop()` |
| `Subject-02-CIS-Apple-iPadOS-26` | [`code_05_byod_handoff_watch_lockscreen_guard.py`](./Subject-02-CIS-Apple-iPadOS-26/code_05_byod_handoff_watch_lockscreen_guard.py) | `[3]` | `CIS 2.2.1.10-2.2.1.14` | `enforce_lockscreen_and_handoff_guard()` |
| `Subject-02-CIS-Apple-iPadOS-26` | [`code_06_byod_safari_domains_guard.py`](./Subject-02-CIS-Apple-iPadOS-26/code_06_byod_safari_domains_guard.py) | `[2, 3]` | `CIS 2.2.2.1-2.3.1` | `enforce_safari_and_managed_domains()` |
| `Subject-02-CIS-Apple-iPadOS-26` | [`code_07_byod_passcode_policy_guard.py`](./Subject-02-CIS-Apple-iPadOS-26/code_07_byod_passcode_policy_guard.py) | `[3, 4]` | `CIS 2.4.1-2.4.6` | `enforce_ipados_passcode_policy()` |
| `Subject-02-CIS-Apple-iPadOS-26` | [`code_08_byod_wifi_vpn_ddm_guard.py`](./Subject-02-CIS-Apple-iPadOS-26/code_08_byod_wifi_vpn_ddm_guard.py) | `[4]` | `CIS 2.5.1, 2.6.1, DDM` | `enforce_wifi_vpn_and_ddm()` |
| `Subject-02-CIS-Apple-iPadOS-26` | [`code_09_byod_mail_notifications_guard.py`](./Subject-02-CIS-Apple-iPadOS-26/code_09_byod_mail_notifications_guard.py) | `[4, 5]` | `CIS 2.7.1-2.8.1` | `enforce_mail_and_notifications()` |
| `Subject-02-CIS-Apple-iPadOS-26` | [`code_10_byod_apple_intelligence_pcc_guard.py`](./Subject-02-CIS-Apple-iPadOS-26/code_10_byod_apple_intelligence_pcc_guard.py) | `[5]` | `CIS 2.9.1-3.1.1` | `enforce_ipados_ai_and_pcc_lock()` |
| `Subject-02-CIS-Apple-iPadOS-26` | [`code_11_byod_per_app_camera_guard.py`](./Subject-02-CIS-Apple-iPadOS-26/code_11_byod_per_app_camera_guard.py) | `[2]` | `iPadOS 26 Camera Allowlist` | `enforce_per_app_camera_allowlist()` |
| `Subject-02-CIS-Apple-iPadOS-26` | [`code_12_byod_url_filtering_api_guard.py`](./Subject-02-CIS-Apple-iPadOS-26/code_12_byod_url_filtering_api_guard.py) | `[2]` | `iPadOS 26 URL Filtering API` | `enforce_url_filtering_api()` |
| `Subject-02-CIS-Apple-iPadOS-26` | [`code_13_byod_wipe_free_migration_guard.py`](./Subject-02-CIS-Apple-iPadOS-26/code_13_byod_wipe_free_migration_guard.py) | `[1, 4]` | `iPadOS 26 Wipe-Free Migration` | `enforce_wipe_free_mdm_migration()` |
| `Subject-02-CIS-Apple-iPadOS-26` | [`code_14_byod_return_to_service_guard.py`](./Subject-02-CIS-Apple-iPadOS-26/code_14_byod_return_to_service_guard.py) | `[4]` | `iPadOS 26 Return to Service` | `enforce_return_to_service_guard()` |
| `Subject-02-CIS-Apple-iPadOS-26` | [`code_15_byod_external_ai_declaration_guard.py`](./Subject-02-CIS-Apple-iPadOS-26/code_15_byod_external_ai_declaration_guard.py) | `[5]` | `iPadOS 26 DDM AI Lock` | `enforce_external_ai_declaration()` |
| `Subject-02-CIS-Apple-iPadOS-26` | [`code_16_byod_vpp_app_distribution_guard.py`](./Subject-02-CIS-Apple-iPadOS-26/code_16_byod_vpp_app_distribution_guard.py) | `[1]` | `CIS 2.0 ABM Apps & Books` | `enforce_vpp_managed_apps()` |
| `Subject-02-CIS-Apple-iPadOS-26` | [`code_17_byod_pcc_multi_endpoint_dns_guard.py`](./Subject-02-CIS-Apple-iPadOS-26/code_17_byod_pcc_multi_endpoint_dns_guard.py) | `[5]` | `CIS 2.9 PCC All 4 Relays` | `enforce_pcc_all_relays_blocked()` |
| `Subject-02-CIS-Apple-iPadOS-26` | [`code_18_byod_safari_heist_cookie_guard.py`](./Subject-02-CIS-Apple-iPadOS-26/code_18_byod_safari_heist_cookie_guard.py) | `[3]` | `CIS 2.2.2.2 HEIST Mitigation` | `enforce_safari_cookie_isolation()` |
| `Subject-02-CIS-Apple-iPadOS-26` | [`code_19_byod_lockscreen_forensic_power_guard.py`](./Subject-02-CIS-Apple-iPadOS-26/code_19_byod_lockscreen_forensic_power_guard.py) | `[3]` | `CIS 2.2.1.13-2.2.1.14` | `enforce_lockscreen_forensic_protection()` |
| `Subject-02-CIS-Apple-iPadOS-26` | [`code_20_supervised_profile_removal_guard.py`](./Subject-02-CIS-Apple-iPadOS-26/code_20_supervised_profile_removal_guard.py) | `[1, 5]` | `CIS 3.1.1 Supervised Lock` | `enforce_supervised_profile_non_removal()` |
