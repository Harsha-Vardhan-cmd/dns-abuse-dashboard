# DNS Abuse Trend Intelligence Dashboard

End-to-end DNS threat detection pipeline — 50,000 synthetic DNS events ingested into Splunk, behavioral detections across three threat categories (fast-flux, DGA, phishing), and live IOC enrichment against 31,986 indicators from URLhaus, ThreatFox, and AlienVault OTX. Findings surface across five dashboard panels mapped to NIST CSF and MITRE ATT&CK.

**[View Project Page →](https://harsha-vardhan-cmd.github.io/dns-abuse-dashboard/)**

![Dashboard](screenshot_page.png)

## Stack
`Python 3` `Splunk Enterprise` `SPL` `abuse.ch` `AlienVault OTX` `MITRE ATT&CK` `NIST CSF`

## Detection Coverage
| Threat Class | ATT&CK Technique |
|---|---|
| Fast-Flux Domains | T1568.001 |
| DGA Scoring | T1568.002 |
| Phishing Candidates | T1566.002 |

## Author
Harsha Vardhan U S — SOC Analyst · MEng Cybersecurity, University of Maryland, College Park
