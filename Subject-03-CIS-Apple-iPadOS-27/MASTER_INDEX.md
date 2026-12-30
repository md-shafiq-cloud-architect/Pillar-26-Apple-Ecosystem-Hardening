# Subject-03-CIS-Apple-iPadOS-27 — MASTER INDEX

| Subject | Code File | Linked Notes | CIS Controls | Guard Function |
| :--- | :--- | :--- | :--- | :--- |
| `Subject-03-CIS-Apple-iPadOS-27` | [`code_01_ipados27_byod_consent_guard.py`](./code_01_ipados27_byod_consent_guard.py) | `[1, 4]` | `CIS 2.1.1 / BYOD Enrollment` | `enforce_ipados27_byod_consent()` |
| `Subject-03-CIS-Apple-iPadOS-27` | [`code_02_ipados27_byod_profile_removal_guard.py`](./code_02_ipados27_byod_profile_removal_guard.py) | `[1, 2]` | `CIS 2.1.2` | `enforce_byod_profile_removable()` |
| `Subject-03-CIS-Apple-iPadOS-27` | [`code_03_ipados27_locked_siri_ai_guard.py`](./code_03_ipados27_locked_siri_ai_guard.py) | `[2]` | `CIS 2.2.1.1 / DDM AI` | `enforce_locked_siri_and_ai()` |
| `Subject-03-CIS-Apple-iPadOS-27` | [`code_04_ipados27_managed_icloud_backup_guard.py`](./code_04_ipados27_managed_icloud_backup_guard.py) | `[2]` | `CIS 2.2.1.2-2.2.1.3` | `enforce_managed_icloud_and_backups()` |
| `Subject-03-CIS-Apple-iPadOS-27` | [`code_05_ipados27_tls_time_ads_guard.py`](./code_05_ipados27_tls_time_ads_guard.py) | `[1, 2]` | `CIS 2.2.1.4-2.2.1.6` | `enforce_tls_time_and_ads()` |
| `Subject-03-CIS-Apple-iPadOS-27` | [`code_06_ipados27_managed_openin_airdrop_guard.py`](./code_06_ipados27_managed_openin_airdrop_guard.py) | `[2]` | `CIS 2.2.1.7-2.2.1.9` | `enforce_managed_openin_and_airdrop()` |
| `Subject-03-CIS-Apple-iPadOS-27` | [`code_07_ipados27_handoff_telemetry_watch_guard.py`](./code_07_ipados27_handoff_telemetry_watch_guard.py) | `[3]` | `CIS 2.2.1.10-2.2.1.12` | `enforce_handoff_telemetry_and_watch()` |
| `Subject-03-CIS-Apple-iPadOS-27` | [`code_08_ipados27_lockscreen_surfaces_guard.py`](./code_08_ipados27_lockscreen_surfaces_guard.py) | `[3]` | `CIS 2.2.1.13-2.2.1.14` | `enforce_lockscreen_surfaces()` |
| `Subject-03-CIS-Apple-iPadOS-27` | [`code_09_ipados27_safari_fraud_cookies_guard.py`](./code_09_ipados27_safari_fraud_cookies_guard.py) | `[1, 3]` | `CIS 2.2.2.1-2.2.2.2` | `enforce_safari_fraud_and_cookies()` |
| `Subject-03-CIS-Apple-iPadOS-27` | [`code_10_ipados27_managed_safari_domains_guard.py`](./code_10_ipados27_managed_safari_domains_guard.py) | `[2, 3]` | `CIS 2.3.1 / iPadOS 27.2` | `enforce_managed_safari_domains()` |
| `Subject-03-CIS-Apple-iPadOS-27` | [`code_11_ipados27_passcode_complexity_guard.py`](./code_11_ipados27_passcode_complexity_guard.py) | `[3, 4]` | `CIS 2.4.1-2.4.3` | `enforce_passcode_complexity()` |
| `Subject-03-CIS-Apple-iPadOS-27` | [`code_12_ipados27_passcode_lockout_guard.py`](./code_12_ipados27_passcode_lockout_guard.py) | `[4]` | `CIS 2.4.4-2.4.6` | `enforce_passcode_lockout_wipe()` |
| `Subject-03-CIS-Apple-iPadOS-27` | [`code_13_ipados27_wifi_mac_randomization_guard.py`](./code_13_ipados27_wifi_mac_randomization_guard.py) | `[4]` | `CIS 2.5.1` | `enforce_wifi_mac_stability()` |
| `Subject-03-CIS-Apple-iPadOS-27` | [`code_14_ipados27_per_app_vpn_guard.py`](./code_14_ipados27_per_app_vpn_guard.py) | `[4]` | `CIS 2.6.1` | `enforce_ipados27_per_app_vpn()` |
| `Subject-03-CIS-Apple-iPadOS-27` | [`code_15_ipados27_mail_containment_guard.py`](./code_15_ipados27_mail_containment_guard.py) | `[4]` | `CIS 2.7.1-2.7.2` | `enforce_enterprise_mail_containment()` |
| `Subject-03-CIS-Apple-iPadOS-27` | [`code_16_ipados27_declarative_account_takeover_guard.py`](./code_16_ipados27_declarative_account_takeover_guard.py) | `[4]` | `iPadOS 27.3 DDM Takeover` | `enforce_declarative_account_takeover()` |
| `Subject-03-CIS-Apple-iPadOS-27` | [`code_17_ipados27_shared_ipad_guest_mode_guard.py`](./code_17_ipados27_shared_ipad_guest_mode_guard.py) | `[4]` | `iPadOS 27.3 Shared Guest` | `enforce_shared_ipad_guest_mode()` |
| `Subject-03-CIS-Apple-iPadOS-27` | [`code_18_ipados27_calendar_nl_ai_guard.py`](./code_18_ipados27_calendar_nl_ai_guard.py) | `[2]` | `iPadOS 27 Calendar AI` | `enforce_calendar_nl_ai_lock()` |
| `Subject-03-CIS-Apple-iPadOS-27` | [`code_19_ipados27_abm_apps_books_vpp_guard.py`](./code_19_ipados27_abm_apps_books_vpp_guard.py) | `[1]` | `CIS 2.0 ABM Apps & Books` | `enforce_abm_apps_and_books()` |
| `Subject-03-CIS-Apple-iPadOS-27` | [`code_20_ipados27_grid_exception_audit_guard.py`](./code_20_ipados27_grid_exception_audit_guard.py) | `[1]` | `CIS v1.0.0 GRIDs` | `enforce_grid_and_exception_governance()` |
