# Subject-02-CIS-Apple-iPadOS-26 — MASTER INDEX

| Subject | Code File | Linked Notes | CIS Controls | Guard Function |
| :--- | :--- | :--- | :--- | :--- |
| `Subject-02-CIS-Apple-iPadOS-26` | [`code_01_byod_enrollment_consent_guard.py`](./code_01_byod_enrollment_consent_guard.py) | `[1, 2]` | `CIS 2.1.1-2.1.2` | `enforce_byod_enrollment_consent()` |
| `Subject-02-CIS-Apple-iPadOS-26` | [`code_02_byod_siri_icloud_backup_guard.py`](./code_02_byod_siri_icloud_backup_guard.py) | `[2]` | `CIS 2.2.1.1-2.2.1.3` | `enforce_siri_icloud_and_backups()` |
| `Subject-02-CIS-Apple-iPadOS-26` | [`code_03_byod_tls_time_ads_guard.py`](./code_03_byod_tls_time_ads_guard.py) | `[2]` | `CIS 2.2.1.4-2.2.1.6` | `enforce_tls_time_and_ads()` |
| `Subject-02-CIS-Apple-iPadOS-26` | [`code_04_byod_managed_openin_airdrop_guard.py`](./code_04_byod_managed_openin_airdrop_guard.py) | `[2, 3]` | `CIS 2.2.1.7-2.2.1.9` | `enforce_managed_openin_and_airdrop()` |
| `Subject-02-CIS-Apple-iPadOS-26` | [`code_05_byod_handoff_watch_lockscreen_guard.py`](./code_05_byod_handoff_watch_lockscreen_guard.py) | `[3]` | `CIS 2.2.1.10-2.2.1.14` | `enforce_lockscreen_and_handoff_guard()` |
| `Subject-02-CIS-Apple-iPadOS-26` | [`code_06_byod_safari_domains_guard.py`](./code_06_byod_safari_domains_guard.py) | `[2, 3]` | `CIS 2.2.2.1-2.3.1` | `enforce_safari_and_managed_domains()` |
| `Subject-02-CIS-Apple-iPadOS-26` | [`code_07_byod_passcode_policy_guard.py`](./code_07_byod_passcode_policy_guard.py) | `[3, 4]` | `CIS 2.4.1-2.4.6` | `enforce_ipados_passcode_policy()` |
| `Subject-02-CIS-Apple-iPadOS-26` | [`code_08_byod_wifi_vpn_ddm_guard.py`](./code_08_byod_wifi_vpn_ddm_guard.py) | `[4]` | `CIS 2.5.1, 2.6.1, DDM` | `enforce_wifi_vpn_and_ddm()` |
| `Subject-02-CIS-Apple-iPadOS-26` | [`code_09_byod_mail_notifications_guard.py`](./code_09_byod_mail_notifications_guard.py) | `[4, 5]` | `CIS 2.7.1-2.8.1` | `enforce_mail_and_notifications()` |
| `Subject-02-CIS-Apple-iPadOS-26` | [`code_10_byod_apple_intelligence_pcc_guard.py`](./code_10_byod_apple_intelligence_pcc_guard.py) | `[5]` | `CIS 2.9.1-3.1.1` | `enforce_ipados_ai_and_pcc_lock()` |
| `Subject-02-CIS-Apple-iPadOS-26` | [`code_11_byod_per_app_camera_guard.py`](./code_11_byod_per_app_camera_guard.py) | `[2]` | `iPadOS 26 Camera Allowlist` | `enforce_per_app_camera_allowlist()` |
| `Subject-02-CIS-Apple-iPadOS-26` | [`code_12_byod_url_filtering_api_guard.py`](./code_12_byod_url_filtering_api_guard.py) | `[2]` | `iPadOS 26 URL Filtering API` | `enforce_url_filtering_api()` |
| `Subject-02-CIS-Apple-iPadOS-26` | [`code_13_byod_wipe_free_migration_guard.py`](./code_13_byod_wipe_free_migration_guard.py) | `[1, 4]` | `iPadOS 26 Wipe-Free Migration` | `enforce_wipe_free_mdm_migration()` |
| `Subject-02-CIS-Apple-iPadOS-26` | [`code_14_byod_return_to_service_guard.py`](./code_14_byod_return_to_service_guard.py) | `[4]` | `iPadOS 26 Return to Service` | `enforce_return_to_service_guard()` |
| `Subject-02-CIS-Apple-iPadOS-26` | [`code_15_byod_external_ai_declaration_guard.py`](./code_15_byod_external_ai_declaration_guard.py) | `[5]` | `iPadOS 26 DDM AI Lock` | `enforce_external_ai_declaration()` |
| `Subject-02-CIS-Apple-iPadOS-26` | [`code_16_byod_vpp_app_distribution_guard.py`](./code_16_byod_vpp_app_distribution_guard.py) | `[1]` | `CIS 2.0 ABM Apps & Books` | `enforce_vpp_managed_apps()` |
| `Subject-02-CIS-Apple-iPadOS-26` | [`code_17_byod_pcc_multi_endpoint_dns_guard.py`](./code_17_byod_pcc_multi_endpoint_dns_guard.py) | `[5]` | `CIS 2.9 PCC All 4 Relays` | `enforce_pcc_all_relays_blocked()` |
| `Subject-02-CIS-Apple-iPadOS-26` | [`code_18_byod_safari_heist_cookie_guard.py`](./code_18_byod_safari_heist_cookie_guard.py) | `[3]` | `CIS 2.2.2.2 HEIST Mitigation` | `enforce_safari_cookie_isolation()` |
| `Subject-02-CIS-Apple-iPadOS-26` | [`code_19_byod_lockscreen_forensic_power_guard.py`](./code_19_byod_lockscreen_forensic_power_guard.py) | `[3]` | `CIS 2.2.1.13-2.2.1.14` | `enforce_lockscreen_forensic_protection()` |
| `Subject-02-CIS-Apple-iPadOS-26` | [`code_20_supervised_profile_removal_guard.py`](./code_20_supervised_profile_removal_guard.py) | `[1, 5]` | `CIS 3.1.1 Supervised Lock` | `enforce_supervised_profile_non_removal()` |
