# Day 4 Detection Accuracy Report

Dataset: **20,000** synthetic events (10,000 Linux + 10,000 Windows).

## Per-Rule Accuracy Table

| Rule ID | TP | FP | FN | Precision | Recall | F1 |
|---|---:|---:|---:|---:|---:|---:|
| `soc-rule-001` | 1 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| `soc-rule-002` | 2 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| `soc-rule-003` | 1 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| **TOTAL** | **4** | **0** | **0** | **1.00** | **1.00** | **1.00** |

## Planted Incidents Verification

| Incident ID | Type | Expected Rule | Host / User | Outcome | Alert ID | Exact Raw Evidence Match |
|---|---|---|---|---|---:|---|
| `INC-001` | `brute_force_then_success` | `soc-rule-001` | `web-srv-01` / `devops` | TP | #1 | Yes |
| `INC-002` | `new_admin_user` | `soc-rule-002` | `app-srv-02` / `sysmaint_tmp` | TP | #2 | Yes |
| `INC-003` | `new_admin_user` | `soc-rule-002` | `FIN-WS-04` / `backup_admin` | TP | #3 | Yes |
| `INC-004` | `suspicious_powershell` | `soc-rule-003` | `HR-WS-02` / `corp\a.verma` | TP | #4 | Yes |

## Benign Lookalike Noise Checks

| Source | Host / User | Note | Triggered Alert? |
|---|---|---|---|
| `linux` | `web-srv-01` / `r.patel` | Only 2 failed SSH logins before success (below brute-force threshold of 5). | No (Clean) |
| `windows` | `DC-01` / `intern_temp` | Non-admin user added to Interns group (not privileged Administrators). | No (Clean) |

## False Positives & Misses Analysis

- **False Positives (FP):** 0
- **Missed Incidents (FN):** 0

- On the current Day 1 synthetic dataset, all 4 planted incidents matched 1-to-1 with exact raw log lines, and neither benign lookalike triggered an alert.
- **Honest Limitation:** These 1.00 metrics reflect a clean synthetic dataset with clear separation between attacks and background noise. On real small-office logs, expect occasional false positives from repeated password typos during credential rotation (`soc-rule-001`), approved IT admin onboarding (`soc-rule-002`), or legitimate base64 deployment scripts (`soc-rule-003`).
