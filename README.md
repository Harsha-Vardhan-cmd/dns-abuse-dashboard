# DNS Abuse Trend Intelligence Dashboard

> **Real-time DNS threat detection pipeline** — synthetic log generation → Splunk ingestion → SPL-based behavioral detection → multi-feed IOC enrichment → five-panel live dashboard.

---

## Overview

This project demonstrates an end-to-end **DNS abuse detection and threat intelligence pipeline** built for a Security Operations context. It simulates a production-grade analyst workflow: ingest high-volume DNS telemetry, run behavioral detections across three threat categories, enrich matches against live open-source threat intelligence feeds, and surface everything in a Splunk dashboard built for rapid triage.

Designed and built as a portfolio project by **Harsha Vardhan U S** — SOC Analyst at the University of Maryland Police Department and MEng Cybersecurity candidate at UMD — to demonstrate applied detection engineering, threat intel integration, and SIEM development skills relevant to Security Operations roles.

---

## Architecture

```
generate_dns_logs.py
        │
        ▼
  dns_logs.txt (50,000 synthetic DNS events, today's date window)
        │
        ▼
Splunk Enterprise (index: dns_logs, sourcetype: dns_custom)
        │
        ├──▶ SPL Detection Queries (detection_queries.spl)
        │         ├── Fast-Flux Domain Detection
        │         ├── DGA Domain Scoring
        │         └── Phishing Domain Candidates
        │
        ├──▶ IOC Enrichment (ioc_enrichment.py)
        │         ├── abuse.ch URLhaus (~30k domains)
        │         ├── abuse.ch ThreatFox (~950 IOCs)
        │         └── AlienVault OTX (~700 indicators)
        │              └──▶ malicious_domains_lookup.csv
        │
        └──▶ dns_abuse_dashboard.xml (5-panel Splunk Classic Dashboard)
                  ├── DGA Detections Over Time (timechart)
                  ├── Fast Flux Domains (table)
                  ├── Phishing Candidates (table)
                  ├── IOC Matches from Threat Intel Feeds (table)
                  └── Top Suspicious Internal Clients (table)
```

---

## Detection Logic

### Fast-Flux Domain Detection
Identifies domains exhibiting rapid IP rotation — a hallmark of botnet C2, malware distribution, and bulletproof hosting infrastructure. Detection logic flags domains with high unique IP answer counts and abnormally low TTL variance across a rolling time window.

### DGA Domain Scoring
Scores DNS queries using entropy-based and n-gram heuristics to surface algorithmically generated domains. DGA traffic is a primary indicator of malware beaconing — ransomware families, banking trojans, and RATs all rely on DGA for C2 resilience. Detections are trended over time to show beaconing cadence.

### Phishing Domain Candidates
Identifies domains using lookalike patterns targeting high-value brands — typosquatting, combosquatting, and subdomain abuse. Cross-referenced against the IOC lookup for confirmed threat intel matches.

### IOC Enrichment
A Python pipeline pulls live indicators from three OSINT feeds, deduplicates across sources, and writes a unified lookup CSV that Splunk joins against every DNS query at search time:

| Feed | Source | IOC Count |
|------|--------|-----------|
| URLhaus | abuse.ch | ~30,000 |
| ThreatFox | abuse.ch | ~950 |
| AlienVault OTX | AT&T Cybersecurity | ~700 |

---

## NIST CSF Mapping

| Dashboard Panel | CSF Function | CSF Category |
|----------------|--------------|--------------|
| DGA Detections Over Time | **Detect** | Anomalies & Events (DE.AE) |
| Fast Flux Domains | **Detect** | Security Continuous Monitoring (DE.CM) |
| Phishing Candidates | **Detect** | Security Continuous Monitoring (DE.CM) |
| IOC Matches from Threat Intel Feeds | **Identify** | Threat Intelligence (ID.RA) |
| Top Suspicious Internal Clients | **Respond** | Analysis (RS.AN) |

---

## Tech Stack

| Component | Technology |
|-----------|------------|
| Log Generation | Python 3 |
| SIEM | Splunk Enterprise 10.2 |
| Query Language | SPL (Search Processing Language) |
| Threat Intel | abuse.ch URLhaus, ThreatFox, AlienVault OTX |
| Enrichment Pipeline | Python 3 (`requests`, `csv`, `zipfile`) |
| Dashboard | Splunk Classic XML |

---

## Project Structure

```
ABUSE_DASHBOARD/
├── generate_dns_logs.py        # Synthetic DNS log generator (50k events)
├── dns_logs.txt                # Generated log file (Splunk monitor input)
├── ioc_enrichment.py           # Multi-feed IOC enrichment pipeline
├── malicious_domains_lookup.csv# Merged threat intel lookup (Splunk)
├── detection_queries.spl       # SPL detections: fast-flux, DGA, phishing
├── dashboard.xml               # Splunk Classic XML dashboard (5 panels)
├── splunk_setup.md             # Splunk install and configuration guide
└── README.md                   # This file
```

---

## Setup & Deployment

### Prerequisites
- Python 3.9+
- Splunk Enterprise (free license — 500MB/day ingest limit)
- Free API keys: [AlienVault OTX](https://otx.alienvault.com) | [abuse.ch](https://auth.abuse.ch)

### 1. Generate Synthetic DNS Logs
```bash
python3 generate_dns_logs.py
# Outputs: dns_logs.txt (~50,000 events, ~4.75 MB)
```

### 2. Configure Splunk
```bash
# Create index
/Applications/splunk/bin/splunk add index dns_logs

# Add file monitor
/Applications/splunk/bin/splunk add monitor /path/to/ABUSE_DASHBOARD/dns_logs.txt \
  -index dns_logs -sourcetype dns_custom

# Register lookup definition
cat >> /Applications/splunk/etc/apps/search/local/transforms.conf << 'EOF'
[malicious_domains_lookup]
filename = malicious_domains_lookup.csv
EOF
```

### 3. Run IOC Enrichment
```bash
export OTX_API_KEY='your_otx_key'
export ABUSECH_AUTH_KEY='your_abusech_key'
python3 ioc_enrichment.py

# Copy lookup to Splunk
cp malicious_domains_lookup.csv /Applications/splunk/etc/apps/search/lookups/
/Applications/splunk/bin/splunk restart
```

### 4. Deploy Dashboard
```bash
cp dashboard.xml /Applications/splunk/etc/apps/search/local/data/ui/views/dns_abuse_dashboard.xml
/Applications/splunk/bin/splunk restart
```

Navigate to **http://localhost:8000** → Dashboards → **DNS Abuse Trend Intelligence**.

---

## Security Notes

- API keys are read exclusively from environment variables — never hardcoded in source files.
- Do not commit `.env` files or export keys into version-controlled scripts.
- Rotate any key that has been exposed in a shell history or chat interface immediately.

---

## Author

**Harsha Vardhan U S**  
SOC Analyst · University of Maryland Police Department  
MEng Cybersecurity · University of Maryland, College Park  
[LinkedIn](https://linkedin.com/in/harshavardhanus) · [GitHub](https://github.com/Harsha-Vardhan-cmd) · [Portfolio](https://harsha09@umd.edu)

---

*Built to demonstrate detection engineering, threat intelligence automation, and SIEM development in a Security Operations context.*
