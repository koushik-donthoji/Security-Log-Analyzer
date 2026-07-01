# Enterprise SIEM — Real-Time Threat Detection System

A full-stack Security Information and Event Management (SIEM) system
built for B.Tech Major Project in Cybersecurity.

## Architecture

```
Log Sources (System/Web/Network)
        ↓
Log Collector (log_collector.py)     ← Filebeat-style agent
        ↓
Threat Engine (threat_engine.py)     ← Logstash-style processing
        ↓
Alert System (alerting.py)           ← Email / Webhook notifications
        ↓
Flask API (app.py)                   ← REST API backend
        ↓
Dashboard (templates/index.html)     ← Real-time Kibana-style UI
```

## Detection Rules (10 MITRE ATT&CK mapped rules)

 Rule | Severity | MITRE 

 Brute Force Login | HIGH | T1110 
 SQL Injection | CRITICAL | T1190 
 XSS Attempt | HIGH | T1059.007 
 Port Scan | MEDIUM | T1046 
 Privilege Escalation | CRITICAL | T1548 
 Malware Download | CRITICAL | T1105 
 Directory Traversal | HIGH | T1083 
 SSH Anomaly | MEDIUM | T1021.004 
 DDoS Activity | HIGH | T1498 
 Rootkit/Backdoor | CRITICAL | T1014 

## Setup

```bash
pip install -r requirements.txt
py app.py
# Open http://localhost:5000
```

## Features

- Real-time log ingestion and threat detection
- 10 detection rules mapped to MITRE ATT&CK framework
- Live threat feed with severity classification
- Brute force detection with IP tracking
- Top attacker IPs and attack type analytics
- Manual log injection for testing
- Email and webhook alerting (configurable in alerting.py)
- REST API for external log ingestion (Filebeat compatible)

## API Endpoints

 Endpoint | Method | Description
----------|--------|------------
 /api/stats | GET | Dashboard statistics
 /api/threats | GET | Recent threats list
 /api/logs | GET | Recent log entries
 /api/ingest | POST | Ingest custom log lines
 /api/threat_rules | GET | All detection rules

## Project Files

```
siem/
├── app.py              ← Flask web server + API
├── threat_engine.py    ← Core detection rules engine
├── log_collector.py    ← Log ingestion + simulation
├── alerting.py         ← Email/webhook notifications
├── requirements.txt
├── logs/               ← Log file storage
└── templates/
    └── index.html      ← Real-time SIEM dashboard
```

Submitted by :
Koushik Donthoji
