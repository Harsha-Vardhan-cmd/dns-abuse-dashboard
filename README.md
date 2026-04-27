# DNS Abuse Trend Intelligence Dashboard

This project generates a large synthetic DNS resolver-style log for Splunk, ships four detection searches you can operationalize, enriches indicators from three public feeds into a Splunk lookup, and packages a five-panel dashboard for analyst review. It is designed for a local macOS lab using Python 3.14 and Splunk Free.

## Run order (exact commands)

```bash
cd /Users/harshav/Documents/ABUSE_DASHBOARD
python3 generate_dns_logs.py
```

```bash
export OTX_API_KEY="your_otx_api_key"
export ABUSECH_AUTH_KEY="your_abuse_ch_auth_key"
python3 ioc_enrichment.py
```

`ABUSECH_AUTH_KEY` is required for ThreatFox as of 2025+ community API policy; register at [auth.abuse.ch](https://auth.abuse.ch/). `OTX_API_KEY` is required for subscribed pulse pulls from [AlienVault OTX](https://otx.alienvault.com/).

Install and configure Splunk using the step-by-step guide in `splunk_setup.md` (download, install, index creation, `inputs.conf`, `props.conf`, lookup copy, `transforms.conf`, dashboard XML install path).

After Splunk ingests `dns_logs.txt`, open the dashboard URL documented in `splunk_setup.md` or paste searches from `detection_queries.spl` into **Search & Reporting**.

## What each detection method catches (and why)

- **DGA-style labels (Query 1 / Panel 1):** Scores the leftmost DNS label for length band, digits, low vowel density, and absence from a small allowlist of popular legitimate apex domains. DGAs used by malware families often cluster in that mechanical feature space, so a high score is a triage signal, not a conviction.

- **Fast flux (Query 2 / Panel 2):** Aggregates per QNAME the distinct answer count and mean TTL. Many rotating A records with short TTLs are common in resilient malicious infrastructure; the test is intentionally blunt so you can tune thresholds per environment.

- **Phishing candidates (Query 3 / Panel 3):** Case-insensitive brand tokens embedded in a hostname that is not exactly the vendor apex domain. This mirrors how credential phishing domains are constructed while filtering obvious benign hits.

- **IOC match (Query 4 / Panel 4):** Joins live DNS queries to the merged CSV lookup. A hit means the QNAME appeared in at least one reputable external feed during enrichment—high signal for containment decisions once corroborated.

- **Top internal clients (Panel 5):** Recombines the DGA, fast-flux, phishing, and IOC conditions at the event level and counts how many suspicious queries each RFC1918 client emitted, helping prioritize hosts for endpoint interviews.

## Threat intel feeds (and why each was chosen)

- **URLhaus (abuse.ch CSV via `/downloads/csv/`):** High-volume, community-curated malicious URLs; hostnames extracted from URLs map cleanly to DNS IOC pivots for malware distribution stages.

- **ThreatFox (abuse.ch API `get_iocs`):** Structured recent IOCs with malware typing; domains and URL hostnames complement URLhaus with more granular threat typing straight from analysts.

- **AlienVault OTX subscribed pulses:** Curated community pulse indicators with campaign context (`otx_pulse:<title>` is encoded into `threat_type` while `feed_source` stays `alienvault_otx` to match the three-column lookup schema).

## NIST CSF 2.0 mapping (informal)

| Component | Primary CSF functions |
|-----------|------------------------|
| `generate_dns_logs.py` | **DE.AE** (analytic preparation / representative telemetry for analytics tuning) |
| Splunk index + parsing (`splunk_setup.md`) | **DE.CM** (continuous monitoring plumbing) |
| `detection_queries.spl` | **DE.AE**, **RS.AN** (adverse analytic patterns, investigation support) |
| `ioc_enrichment.py` + lookup | **ID.RA**, **PR.PS** (threat awareness inputs, supply-chain style enrichment) |
| `dashboard.xml` | **RS.CO**, **GV.OC** (operational communication, oversight of detections) |

## Known limitations

- Synthetic data simplifies reality: no NXDOMAIN storms, no DNSSEC, no CDN benign explanations, and phishing logic is substring-based (expect false positives and false negatives).

- Splunk Free caps indexing volume and omits premium security content; searches are educational baselines, not production detections.

- Threat intel is **point-in-time**; stale rows can false-positive if infrastructure changes hands. ThreatFox requires `ABUSECH_AUTH_KEY`; without it the script still runs but skips that source.

- The URLhaus `/downloads/csv/` payload is a **ZIP** containing `csv.txt`; the enrichment script unpacks it automatically.

## What I would build next with more time

- Push detections into **Splunk Enterprise Security** correlation searches with risk scoring and asset identity joins.

- Add **passive DNS** and **certificate transparency** pivots for each flagged QNAME.

- Automate weekly enrichment with **versioned lookups** and diff alerts for net-new domains.

- Package everything as a proper Splunk **add-on** with `default/` and `metadata/` so installation is one tarball to `$SPLUNK_HOME/etc/apps/`.
