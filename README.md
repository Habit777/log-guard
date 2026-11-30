# Log-Guard: Web Server Access Log Analyzer

A lightweight, zero-dependency defensive Python CLI tool for Blue Teams and system administrators to parse Apache/Nginx access logs, detect directory enumeration and brute-force attacks, monitor live traffic, and generate firewall blocklists.

## Features
- **Brute-Force & Scanner Detection:** Flags IPs exceeding configurable 401/403/404 error thresholds.
- **Sensitive Path Probe Alerts:** Detects automated scans targeting `.env`, `.git`, `wp-login.php`, `/admin`, and config files.
- **Automated Firewall Rule Generator:** Exports ready-to-apply block rules for **Nginx**, **UFW**, **iptables**, or raw IP lists.
- **Real-Time Live Monitoring (`--watch`):** Tails active log files in real time and triggers instant alerts on suspicious activity.
- **Zero External Dependencies:** Built purely with Python standard libraries (`re`, `collections`, `json`, `argparse`).

## Usage

Analyze a log file and generate Nginx firewall rules:

    python analyzer.py -f sample_access.log --block-list nginx

Monitor a live access log in real time:

    python analyzer.py -f /var/log/nginx/access.log --watch

## Disclaimer
Intended strictly for defensive server monitoring, log auditing, and educational use.
