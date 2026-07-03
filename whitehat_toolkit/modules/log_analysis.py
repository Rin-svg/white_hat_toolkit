"""
Module Logs — Skills sources: analyzing-linux-audit-logs-for-intrusion,
analyzing-web-server-logs-for-intrusion, detecting-rdp-brute-force-attacks,
detecting-port-scanning-with-fail2ban, building-soc-metrics-and-kpi-tracking
"""
import re
from collections import defaultdict
from datetime import datetime

SSH_FAIL_RE = re.compile(
    r"Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>[\d.]+) port (?P<port>\d+)"
)
SSH_INVALID_RE = re.compile(r"Invalid user (?P<user>\S+) from (?P<ip>[\d.]+)")
APACHE_RE = re.compile(
    r'(?P<ip>[\d.]+) \S+ \S+ \[(?P<time>[^\]]+)\] "(?P<method>\S+) (?P<path>\S+) \S+" (?P<status>\d{3})'
)
SCANNER_PATH_HINTS = (
    "/wp-login", "/.env", "/admin", "/phpmyadmin", "/.git", "/etc/passwd",
    "/wp-admin", "/xmlrpc.php", "/.aws", "/config.php",
)


def analyze_ssh_auth_log(path: str, brute_force_threshold: int = 5) -> dict:
    """Detecte les tentatives de brute force SSH (Linux /var/log/auth.log)."""
    attempts = defaultdict(int)
    users_targeted = defaultdict(set)
    with open(path, "r", errors="ignore") as f:
        for line in f:
            m = SSH_FAIL_RE.search(line) or SSH_INVALID_RE.search(line)
            if m:
                ip = m.group("ip")
                attempts[ip] += 1
                users_targeted[ip].add(m.group("user"))

    suspects = [
        {"ip": ip, "attempts": count, "distinct_users_tried": len(users_targeted[ip])}
        for ip, count in attempts.items()
        if count >= brute_force_threshold
    ]
    suspects.sort(key=lambda x: -x["attempts"])
    return {
        "total_failed_lines": sum(attempts.values()),
        "distinct_source_ips": len(attempts),
        "brute_force_suspects": suspects,
    }


def analyze_web_access_log(path: str, scan_threshold_404: int = 10) -> dict:
    """Detecte un comportement de scan/recon dans un access log Apache/Nginx (format combined)."""
    requests_by_ip = defaultdict(int)
    not_found_by_ip = defaultdict(int)
    scanner_hits = defaultdict(list)

    with open(path, "r", errors="ignore") as f:
        for line in f:
            m = APACHE_RE.search(line)
            if not m:
                continue
            ip = m.group("ip")
            status = m.group("status")
            path_req = m.group("path")
            requests_by_ip[ip] += 1
            if status == "404":
                not_found_by_ip[ip] += 1
            if any(h in path_req for h in SCANNER_PATH_HINTS):
                scanner_hits[ip].append(path_req)

    suspects = []
    for ip, count_404 in not_found_by_ip.items():
        if count_404 >= scan_threshold_404 or scanner_hits.get(ip):
            suspects.append({
                "ip": ip,
                "total_requests": requests_by_ip[ip],
                "not_found_count": count_404,
                "sensitive_paths_probed": sorted(set(scanner_hits.get(ip, []))),
            })
    suspects.sort(key=lambda x: -x["not_found_count"])
    return {
        "distinct_source_ips": len(requests_by_ip),
        "scan_suspects": suspects,
    }
