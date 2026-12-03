# Automated SSH Brute-Force Detector & Blocker

A Python log-analysis and automated response tool that parses SSH authentication logs, counts failed attempts per source IP within a rolling time window, respects IP whitelists, and outputs or applies firewall block rules.

## Features
- **Sliding Window Detection:** Flags source IPs reaching the failure threshold within `window_seconds`.
- **IP Whitelisting:** Skips trusted or loopback addresses configured in `whitelist_ips`.
- **Safe Dry-Run & Firewall Mode:** Runs in dry-run mode by default and supports Windows Firewall (`netsh advfirewall`) rule creation via `--apply-firewall`.
- **Audit Logging:** Records parsed events, detections, and block actions to `logs/ssh_blocker.log`.

## MITRE ATT&CK Mapping
- **T1110.001 (Brute Force: Password Guessing):** Detects repeated failed password attempts against SSH accounts.

## Usage
```powershell
python -m venv venv
.\venv\Scripts\Activate.ps1
python .\detector.py