# Splunk Free on macOS — Install, Index DNS Logs, and Load the Dashboard

This guide assumes you have never installed Splunk on this Mac. All paths use your project folder:

`/Users/harshav/Documents/ABUSE_DASHBOARD`

---

## Part 1 — Download Splunk Enterprise (Free license)

Splunk’s **free** tier is Splunk Enterprise running under the **Splunk Free** license (limited indexing and features, fine for this lab).

1. Open **Terminal** (Applications → Utilities → Terminal).

2. Create a working directory and download the macOS **`.tgz`** package with `curl` (Intel build; runs on Apple Silicon Macs under Rosetta 2 if prompted):

```bash
mkdir -p ~/splunk_downloads
cd ~/splunk_downloads
curl -L -O "https://download.splunk.com/products/splunk/releases/10.2.2/osx/splunk-10.2.2-80b90d638de6-darwin-intel.tgz"
```

The `-L` flag follows redirects. The file is large (~947 MB); wait until `curl` finishes.

3. Optional — verify the download completed:

```bash
ls -lh splunk-10.2.2-80b90d638de6-darwin-intel.tgz
```

You should see a file size matching the download (hundreds of MB, not zero bytes).

---

## Part 2 — Install Splunk

1. Choose an install location. Two common options:

   - **Option A (recommended for learning):** your home folder, e.g. `~/splunk`
   - **Option B:** `/Applications/splunk` (create the folder first)

Example for **Option A**:

```bash
cd ~
tar xvzf ~/splunk_downloads/splunk-10.2.2-80b90d638de6-darwin-intel.tgz
```

This creates a folder named `splunk` in your home directory: `~/splunk`.

From here, this guide uses:

```text
$SPLUNK_HOME = ~/splunk
```

If you installed elsewhere, substitute your path wherever you see `~/splunk`.

---

## Part 3 — Start Splunk and accept the license

1. Start Splunk (first run will ask you to read and accept the license):

```bash
~/splunk/bin/splunk start --accept-license
```

2. When prompted, create an **administrator username and password** and remember them. This is the login for the Splunk Web UI.

3. Confirm Splunk is running:

```bash
~/splunk/bin/splunk status
```

You should see **splunkd** running.

4. Open Splunk Web in a browser:

```text
https://localhost:8000
```

If your browser warns about the certificate, continue for local use (Splunk uses a self-signed certificate).

---

## Part 4 — Create the `dns_logs` index

Run this **exact** Splunk CLI command (one line):

```bash
~/splunk/bin/splunk add index dns_logs -auth admin:YOUR_ADMIN_PASSWORD
```

Replace `YOUR_ADMIN_PASSWORD` with the password you set. Example if your password is `ChangeMe123!`:

```bash
~/splunk/bin/splunk add index dns_logs -auth admin:ChangeMe123!
```

You should see a confirmation that the index was created.

---

## Part 5 — Generate synthetic DNS logs (if you have not already)

In Terminal:

```bash
cd /Users/harshav/Documents/ABUSE_DASHBOARD
python3 generate_dns_logs.py
```

Confirm that `dns_logs.txt` exists in that folder.

---

## Part 6 — Tell Splunk to monitor `dns_logs.txt`

Splunk reads **configuration files** from `$SPLUNK_HOME/etc/apps/`. The built-in **Search & Reporting** app is named `search`. You will add local config under that app.

1. Create local config directories if they do not exist:

```bash
mkdir -p ~/splunk/etc/apps/search/local
```

2. Edit **inputs.conf** (create the file if missing):

```bash
nano ~/splunk/etc/apps/search/local/inputs.conf
```

3. Paste this **entire** block (monitor stanza uses your **absolute** project path):

```ini
[monitor:///Users/harshav/Documents/ABUSE_DASHBOARD/dns_logs.txt]
disabled = false
sourcetype = dns_custom
index = dns_logs
```

4. Save and exit (`Ctrl+O`, Enter, `Ctrl+X` in nano).

5. Restart Splunk so inputs are picked up:

```bash
~/splunk/bin/splunk restart
```

---

## Part 7 — Parse timestamps and key=value fields (`props.conf`)

1. Edit **props.conf**:

```bash
nano ~/splunk/etc/apps/search/local/props.conf
```

2. Paste this block:

```ini
[dns_custom]
SHOULD_LINEMERGE = false
LINE_BREAKER = ([\r\n]+)
TRUNCATE = 0
TIME_PREFIX = ^
TIME_FORMAT = %Y-%m-%d %H:%M:%S
MAX_TIMESTAMP_LOOKAHEAD = 19
EXTRACT-dns_fields = CLIENT=(?<CLIENT>[^\s]+)\s+QUERY=(?<QUERY>[^\s]+)\s+TYPE=(?<TYPE>[^\s]+)\s+ANSWER=(?<ANSWER>[^\s]+)\s+TTL=(?<TTL>\d+)
```

3. Save and exit.

4. Restart Splunk again:

```bash
~/splunk/bin/splunk restart
```

---

## Part 8 — Threat intel lookup for the IOC panel (CSV + `transforms.conf`)

1. Build the lookup CSV on your Mac (runs URLhaus always; ThreatFox and OTX need keys):

```bash
cd /Users/harshav/Documents/ABUSE_DASHBOARD
export OTX_API_KEY="paste_your_otx_key_here"
export ABUSECH_AUTH_KEY="paste_your_abuse_ch_key_here"
python3 ioc_enrichment.py
```

`ABUSECH_AUTH_KEY` is **mandatory** for ThreatFox as of the current abuse.ch community API policy; register at [https://auth.abuse.ch/](https://auth.abuse.ch/). If you omit it, the script still finishes and writes a lookup using the other sources.

2. Copy the generated lookup file into the Search app:

```bash
cp /Users/harshav/Documents/ABUSE_DASHBOARD/malicious_domains_lookup.csv ~/splunk/etc/apps/search/lookups/
```

If `lookups` does not exist:

```bash
mkdir -p ~/splunk/etc/apps/search/lookups
cp /Users/harshav/Documents/ABUSE_DASHBOARD/malicious_domains_lookup.csv ~/splunk/etc/apps/search/lookups/
```

3. Edit **transforms.conf**:

```bash
nano ~/splunk/etc/apps/search/local/transforms.conf
```

4. Paste:

```ini
[malicious_domains_lookup]
filename = malicious_domains_lookup.csv
case_sensitive_match = false
```

5. Save, exit, restart:

```bash
~/splunk/bin/splunk restart
```

---

## Part 9 — Verify data is flowing (SPL)

1. Log in to Splunk Web: `https://localhost:8000`

2. Open **Search & Reporting**.

3. Set the time picker (upper right) to **All time** for the first test.

4. Run this **verification** search:

```spl
index=dns_logs sourcetype=dns_custom
| head 10
| table _time CLIENT QUERY TYPE ANSWER TTL
```

You should see ten rows with extracted fields. If **No results**, wait 30–60 seconds, check that `dns_logs.txt` is not empty, and confirm the path in `inputs.conf` matches exactly.

---

## Part 10 — Install the dashboard XML

Simple XML dashboards live under the **Search** app’s **ui/views** tree.

1. Copy the dashboard file:

```bash
mkdir -p ~/splunk/etc/apps/search/local/data/ui/views
cp /Users/harshav/Documents/ABUSE_DASHBOARD/dashboard.xml ~/splunk/etc/apps/search/local/data/ui/views/dns_abuse_trends.xml
```

2. Restart Splunk:

```bash
~/splunk/bin/splunk restart
```

3. In Splunk Web, open this URL (adjust if you changed host or port):

```text
https://localhost:8000/en-US/app/search/dns_abuse_trends
```

You can also open **Dashboards** in the app menu and look for **DNS Abuse Trends** if the label appears in the UI (depending on Splunk version, navigation may vary; the direct URL is reliable).

---

## Quick reference — important paths

| Item | Path |
|------|------|
| Splunk home (example) | `~/splunk` |
| Splunk binary | `~/splunk/bin/splunk` |
| Inputs for this project | `~/splunk/etc/apps/search/local/inputs.conf` |
| Parsing rules | `~/splunk/etc/apps/search/local/props.conf` |
| Lookup CSV | `~/splunk/etc/apps/search/lookups/malicious_domains_lookup.csv` |
| Lookup definition | `~/splunk/etc/apps/search/local/transforms.conf` |
| Dashboard XML | `~/splunk/etc/apps/search/local/data/ui/views/dns_abuse_trends.xml` |
| Log file monitored | `/Users/harshav/Documents/ABUSE_DASHBOARD/dns_logs.txt` |

---

## Notes for first-time Splunk users

- **Data model:** Splunk stores raw events in **indexes** (here: `dns_logs`). **Sourcetype** (`dns_custom`) selects parsing rules from `props.conf`.
- **Fields:** The `EXTRACT` in `props.conf` creates **search-time fields** (`CLIENT`, `QUERY`, etc.).
- **Lookups:** Searches reference the **transforms.conf** stanza name `malicious_domains_lookup`, not the filename alone.
- **Splunk Free limits:** Daily indexing volume and features are limited versus a full Enterprise deployment; this lab stays within typical Free usage.

If anything fails, copy the exact error message from Splunk Web (**Job** → **Inspect Job**) or from `~/splunk/var/log/splunk/splunkd.log` when asking for help.
