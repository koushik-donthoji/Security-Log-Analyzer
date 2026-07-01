import smtplib
import json
import threading
import requests as req
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from datetime import datetime

# ── Alert config (edit these)
ALERT_CONFIG = {
    "email": {
        "enabled": False,          # Set True + fill below to get email alerts
        "smtp_host": "smtp.gmail.com",
        "smtp_port": 587,
        "username": "your@gmail.com",
        "password": "your-app-password",
        "to": "alerts@yourdomain.com",
    },
    "webhook": {
        "enabled": False,          # Set True + fill URL for Slack/Teams/Discord
        "url": "https://hooks.slack.com/services/YOUR/WEBHOOK/URL",
    },
    "min_severity": "HIGH",        # Only alert on HIGH and CRITICAL
}

SEVERITY_ORDER = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}

#  In-memory alert log
_alert_log = []

def get_alert_log(limit=50):
    return list(reversed(_alert_log[-limit:]))

def _should_alert(severity):
    min_sev = ALERT_CONFIG.get("min_severity", "HIGH")
    return SEVERITY_ORDER.get(severity, 0) >= SEVERITY_ORDER.get(min_sev, 2)

def _log_alert(threat, channels):
    _alert_log.append({
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "threat_name": threat.get("name"),
        "severity": threat.get("severity"),
        "source_ip": threat.get("source_ip"),
        "channels": channels,
    })

def _send_email(threat):
    cfg = ALERT_CONFIG["email"]
    if not cfg["enabled"]:
        return False
    try:
        msg = MIMEMultipart("alternative")
        msg["Subject"] = f"[SIEM ALERT] {threat['severity']}: {threat['name']}"
        msg["From"] = cfg["username"]
        msg["To"] = cfg["to"]

        body = f"""
SIEM SECURITY ALERT
====================
Threat     : {threat['name']}
Severity   : {threat['severity']}
Time       : {threat['timestamp']}
Source IP  : {threat['source_ip']}
MITRE ATT&CK: {threat['mitre']}

Description:
{threat['description']}

Raw Log:
{threat['raw_log']}

Remediation:
{threat['remediation']}
        """
        msg.attach(MIMEText(body, "plain"))

        with smtplib.SMTP(cfg["smtp_host"], cfg["smtp_port"]) as server:
            server.starttls()
            server.login(cfg["username"], cfg["password"])
            server.sendmail(cfg["username"], cfg["to"], msg.as_string())
        return True
    except Exception as e:
        print(f"[ALERT] Email failed: {e}")
        return False

def _send_webhook(threat):
    cfg = ALERT_CONFIG["webhook"]
    if not cfg["enabled"]:
        return False
    try:
        severity_emoji = {
            "CRITICAL": "🚨", "HIGH": "🔴", "MEDIUM": "🟡", "LOW": "🟢"
        }.get(threat["severity"], "⚠️")

        payload = {
            "text": f"{severity_emoji} *SIEM ALERT — {threat['severity']}*",
            "attachments": [{
                "color": "#FF0000" if threat["severity"] == "CRITICAL" else "#FF6600",
                "fields": [
                    {"title": "Threat", "value": threat["name"], "short": True},
                    {"title": "Source IP", "value": threat["source_ip"], "short": True},
                    {"title": "MITRE", "value": threat["mitre"], "short": True},
                    {"title": "Time", "value": threat["timestamp"], "short": True},
                    {"title": "Description", "value": threat["description"]},
                    {"title": "Remediation", "value": threat["remediation"]},
                ]
            }]
        }
        resp = req.post(cfg["url"], json=payload, timeout=5)
        return resp.status_code == 200
    except Exception as e:
        print(f"[ALERT] Webhook failed: {e}")
        return False

def dispatch_alert(threat):
    """Send alert through all configured channels (non-blocking)."""
    if not _should_alert(threat.get("severity", "LOW")):
        return

    def _send():
        channels = []
        if _send_email(threat):
            channels.append("email")
        if _send_webhook(threat):
            channels.append("webhook")
        _log_alert(threat, channels or ["logged_only"])

    threading.Thread(target=_send, daemon=True).start()
