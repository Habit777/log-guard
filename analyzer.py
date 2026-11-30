import re
import os
import time
import json
import argparse
from collections import Counter

LOG_PATTERN = re.compile(
    r'(?P<ip>\S+) \S+ \S+ \[(?P<time>[^\]]+)\] "(?P<method>\S+) (?P<path>\S+) \S+" (?P<status>\d{3}) (?P<size>\S+) "(?P<referrer>[^"]*)" "(?P<ua>[^"]*)"'
)

SUSPICIOUS_PATHS = (".env", ".git", "wp-login.php", "wp-admin", "phpmyadmin", "admin", "config.php", "shell.php")

def parse_line(line):
    match = LOG_PATTERN.match(line.strip())
    if not match:
        return None
    data = match.groupdict()
    data["status"] = int(data["status"])
    data["is_suspicious_path"] = any(s in data["path"].lower() for s in SUSPICIOUS_PATHS)
    return data

def analyze_log(file_path, error_threshold=3):
    ip_requests = Counter()
    ip_errors = Counter()
    status_counts = Counter()
    suspicious_hits = []
    unparsed_lines = 0

    try:
        with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
            for line_num, line in enumerate(f, 1):
                if not line.strip():
                    continue
                data = parse_line(line)
                if not data:
                    unparsed_lines += 1
                    continue

                ip = data["ip"]
                status = data["status"]

                ip_requests[ip] += 1
                status_counts[status] += 1

                if status in (401, 403, 404):
                    ip_errors[ip] += 1

                if data["is_suspicious_path"]:
                    suspicious_hits.append({
                        "line": line_num,
                        "ip": ip,
                        "time": data["time"],
                        "method": data["method"],
                        "path": data["path"],
                        "status": status,
                        "user_agent": data["ua"]
                    })

    except FileNotFoundError:
        print(f"[!] Error: Log file not found -> {file_path}")
        return None

    flagged_ips = {ip: count for ip, count in ip_errors.items() if count >= error_threshold}

    return {
        "total_requests": sum(ip_requests.values()),
        "unique_ips": len(ip_requests),
        "status_breakdown": dict(status_counts),
        "top_ips": dict(ip_requests.most_common(5)),
        "flagged_bruteforce_ips": flagged_ips,
        "suspicious_path_hits": suspicious_hits,
        "unparsed_lines": unparsed_lines
    }

def generate_block_rules(flagged_ips, firewall_type="nginx", out_file="block_rules.txt"):
    if not flagged_ips:
        print("[*] No malicious IPs exceeded threshold; no firewall rules generated.")
        return

    rules = [f"# Auto-generated {firewall_type.upper()} Firewall Blocklist by Log-Guard"]
    for ip in flagged_ips:
        if firewall_type == "nginx":
            rules.append(f"deny {ip};")
        elif firewall_type == "ufw":
            rules.append(f"sudo ufw deny from {ip} to any")
        elif firewall_type == "iptables":
            rules.append(f"sudo iptables -A INPUT -s {ip} -j DROP")
        else:
            rules.append(ip)

    with open(out_file, "w") as f:
        f.write("\n".join(rules) + "\n")
    print(f"[+] Firewall rules ({firewall_type.upper()}) saved to: {out_file}")

def watch_live_log(file_path, error_threshold=3):
    print(f"[*] Live Monitoring Started on: {file_path} (Press Ctrl+C to stop)\n" + "="*60)
    ip_errors = Counter()
    try:
        with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
            f.seek(0, os.SEEK_END)
            while True:
                line = f.readline()
                if not line:
                    time.sleep(0.5)
                    continue
                data = parse_line(line)
                if not data:
                    continue

                ip = data["ip"]
                status = data["status"]

                if data["is_suspicious_path"]:
                    print(f"[LIVE WARN] {data['time']} | {ip} probed '{data['path']}' (HTTP {status}) | UA: {data['ua']}")

                if status in (401, 403, 404):
                    ip_errors[ip] += 1
                    if ip_errors[ip] == error_threshold:
                        print(f"[LIVE ALERT] {ip} reached {error_threshold} auth/not-found errors! Possible brute-force/scan.")
    except FileNotFoundError:
        print(f"[!] Error: Log file not found -> {file_path}")
    except KeyboardInterrupt:
        print("\n[*] Live monitoring stopped by user.")

def main():
    parser = argparse.ArgumentParser(description="Defensive Web Server Access Log Analyzer & Intrusion Detector")
    parser.add_argument("-f", "--file", required=True, help="Path to Apache/Nginx access.log file")
    parser.add_argument("-t", "--threshold", type=int, default=3, help="401/403/404 error threshold to flag an IP")
    parser.add_argument("-o", "--output", default="log_audit_report.json", help="Output JSON report file")
    parser.add_argument("--block-list", choices=["nginx", "ufw", "iptables", "raw"], help="Generate ready-to-use firewall block rules")
    parser.add_argument("--watch", action="store_true", help="Monitor log file in real-time (like tail -f)")
    args = parser.parse_args()

    if args.watch:
        watch_live_log(args.file, args.threshold)
        return

    print(f"\n[*] Analyzing Log File: {args.file}\n" + "="*55)
    report = analyze_log(args.file, args.threshold)
    if not report:
        return

    print(f"[+] Total Valid Requests : {report['total_requests']}")
    print(f"[+] Unique IP Addresses  : {report['unique_ips']}")
    print(f"[+] HTTP Status Summary  : {report['status_breakdown']}")

    print("\n--- Top Active IPs ---")
    for ip, count in report["top_ips"].items():
        print(f"  - {ip}: {count} requests")

    print(f"\n--- Flagged IPs (>= {args.threshold} Auth/Not-Found Errors) ---")
    if report["flagged_bruteforce_ips"]:
        for ip, err_count in report["flagged_bruteforce_ips"].items():
            print(f"  [ALERT] {ip} -> {err_count} suspicious errors (401/403/404)")
    else:
        print("  [*] None detected.")

    print("\n--- Sensitive Path Probe Detections ---")
    if report["suspicious_path_hits"]:
        for hit in report["suspicious_path_hits"]:
            print(f"  [WARN] {hit['ip']} probed '{hit['path']}' (HTTP {hit['status']}) | UA: {hit['user_agent']}")
    else:
        print("  [*] No sensitive path probes detected.")

    with open(args.output, "w") as out:
        json.dump(report, out, indent=4)
    print(f"\n[+] Full JSON report saved to: {args.output}")

    if args.block_list:
        generate_block_rules(report["flagged_bruteforce_ips"], args.block_list)

if __name__ == "__main__":
    main()
