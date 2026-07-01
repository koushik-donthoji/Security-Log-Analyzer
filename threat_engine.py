import re
import json
from datetime import datetime
from collections import defaultdict

# ── Threat rule definitions ────────────────────────────────────────────────

THREAT_RULES = [
    {
        "id": "BRUTE_FORCE",
        "name": "Brute Force Login Attempt",
        "severity": "HIGH",
        "pattern": r"(failed password|authentication failure|invalid password|failed login)",
        "description": "Multiple failed login attempts detected — possible brute force attack.",
        "remediation": "Block the source IP. Enable account lockout policy. Use MFA.",
        "mitre": "T1110 — Brute Force"
    },
    {
        "id": "SQL_INJECTION",
        "name": "SQL Injection Attempt",
        "severity": "CRITICAL",
        "pattern": r"(union\s+select|drop\s+table|insert\s+into|' or '1'='1|--\s*$|xp_cmdshell|exec\s*\()",
        "description": "SQL injection payload detected in request.",
        "remediation": "Use parameterized queries. Deploy WAF. Review application code.",
        "mitre": "T1190 — Exploit Public-Facing Application"
    },
    {
        "id": "XSS_ATTEMPT",
        "name": "Cross-Site Scripting (XSS) Attempt",
        "severity": "HIGH",
        "pattern": r"(<script|javascript:|onerror=|onload=|alert\(|document\.cookie)",
        "description": "XSS payload detected in HTTP request.",
        "remediation": "Sanitize all user inputs. Implement Content Security Policy headers.",
        "mitre": "T1059.007 — JavaScript"
    },
    {
        "id": "PORT_SCAN",
        "name": "Port Scan Detected",
        "severity": "MEDIUM",
        "pattern": r"(port scan|nmap|masscan|connection refused|syn scan)",
        "description": "Network port scanning activity detected.",
        "remediation": "Enable firewall rules. Monitor with IDS. Block the scanning IP.",
        "mitre": "T1046 — Network Service Discovery"
    },
    {
        "id": "PRIVILEGE_ESCALATION",
        "name": "Privilege Escalation Attempt",
        "severity": "CRITICAL",
        "pattern": r"(sudo:.+incorrect password|su:.+authentication failure|privilege escalation|unauthorized sudo)",
        "description": "Attempt to gain elevated privileges detected.",
        "remediation": "Review sudo rules. Enable PAM logging. Audit user permissions.",
        "mitre": "T1548 — Abuse Elevation Control Mechanism"
    },
    {
        "id": "MALWARE_DOWNLOAD",
        "name": "Malware Download Attempt",
        "severity": "CRITICAL",
        "pattern": r"(wget http|curl http.*\.exe|\.sh.*chmod|base64 -d|/dev/tcp/)",
        "description": "Suspicious file download or reverse shell attempt detected.",
        "remediation": "Block the URL. Isolate the host. Run antivirus scan immediately.",
        "mitre": "T1105 — Ingress Tool Transfer"
    },
    {
        "id": "DIRECTORY_TRAVERSAL",
        "name": "Directory Traversal Attack",
        "severity": "HIGH",
        "pattern": r"(\.\./|\.\.\\|%2e%2e|%252e%252e|/etc/passwd|/etc/shadow|/proc/self)",
        "description": "Path traversal attack detected — attacker trying to access system files.",
        "remediation": "Validate and sanitize file paths. Use chroot jails. Deploy WAF.",
        "mitre": "T1083 — File and Directory Discovery"
    },
    {
        "id": "SSH_ANOMALY",
        "name": "SSH Anomaly Detected",
        "severity": "MEDIUM",
        "pattern": r"(possible break-in attempt|invalid user|did not receive identification|bad protocol version)",
        "description": "Anomalous SSH connection activity detected.",
        "remediation": "Disable root SSH login. Use key-based auth only. Change SSH port.",
        "mitre": "T1021.004 — Remote Services: SSH"
    },
    {
        "id": "DDOS",
        "name": "Possible DDoS Activity",
        "severity": "HIGH",
        "pattern": r"(too many connections|connection flood|rate limit exceeded|syn flood|udp flood)",
        "description": "High-volume connection attempts suggesting DDoS attack.",
        "remediation": "Enable rate limiting. Use CDN with DDoS protection. Contact ISP.",
        "mitre": "T1498 — Network Denial of Service"
    },
    {
        "id": "ROOTKIT",
        "name": "Rootkit / Backdoor Activity",
        "severity": "CRITICAL",
        "pattern": r"(rootkit|backdoor|reverse shell|bind shell|netcat.*-e|nc.*-lvp)",
        "description": "Rootkit or backdoor activity detected on the system.",
        "remediation": "Isolate machine immediately. Forensic analysis required. Rebuild from clean image.",
        "mitre": "T1014 — Rootkit"
    },
]

# ── Brute force tracker (in-memory) ───────────────────────────────────────
_failed_login_tracker = defaultdict(list)
BRUTE_FORCE_THRESHOLD = 5
BRUTE_FORCE_WINDOW = 60  # seconds

def _extract_ip(log_line):
    match = re.search(r'\b(\d{1,3}(?:\.\d{1,3}){3})\b', log_line)
    return match.group(1) if match else "unknown"

def _is_brute_force(log_line, ip):
    now = datetime.now().timestamp()
    _failed_login_tracker[ip] = [
        t for t in _failed_login_tracker[ip]
        if now - t < BRUTE_FORCE_WINDOW
    ]
    _failed_login_tracker[ip].append(now)
    return len(_failed_login_tracker[ip]) >= BRUTE_FORCE_THRESHOLD

def analyze_log(log_line, source="system"):
    """
    Analyze a single log line against all threat rules.
    Returns a list of threat dicts (empty if no threats found).
    """
    threats = []
    log_lower = log_line.lower()
    ip = _extract_ip(log_line)
    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    for rule in THREAT_RULES:
        if re.search(rule["pattern"], log_lower, re.IGNORECASE):
            # Extra brute-force threshold check
            if rule["id"] == "BRUTE_FORCE":
                if not _is_brute_force(log_line, ip):
                    continue

            threats.append({
                "id": rule["id"],
                "name": rule["name"],
                "severity": rule["severity"],
                "description": rule["description"],
                "remediation": rule["remediation"],
                "mitre": rule["mitre"],
                "source_ip": ip,
                "source": source,
                "raw_log": log_line.strip(),
                "timestamp": ts,
            })
    return threats


def analyze_batch(log_lines, source="system"):
    """Analyze a list of log lines, return all threats found."""
    all_threats = []
    for line in log_lines:
        if line.strip():
            all_threats.extend(analyze_log(line, source))
    return all_threats


if __name__ == "__main__":
    test_logs = [
        "Apr 15 12:01:33 server sshd[1234]: Failed password for root from 192.168.1.100 port 22",
        "192.168.1.50 - - [15/Apr/2024] 'GET /page?id=' OR '1'='1 HTTP/1.1' 200",
        "192.168.1.75 - - [15/Apr/2024] 'GET /search?q=<script>alert(1)</script> HTTP/1.1' 200",
        "Apr 15 12:05:00 server sudo: user : incorrect password attempt",
        "Normal log line with no threat content here",
    ]
    for log in test_logs:
        results = analyze_log(log)
        if results:
            for t in results:
                print(f"[{t['severity']}] {t['name']} — {t['source_ip']}")
        else:
            print(f"[CLEAN] {log[:60]}")
