# pip3 install --upgrade pip
# This script uses only the Python 3 standard library (no extra packages).
# ThreatFox requires a free abuse.ch Auth-Key: https://auth.abuse.ch/
#   export ABUSECH_AUTH_KEY="your_key_here"
# AlienVault OTX requires:
#   export OTX_API_KEY="your_otx_key_here"
# Or create ioc_local.env in this folder (same directory as this script) with:
#   OTX_API_KEY=...
#   ABUSECH_AUTH_KEY=...

from __future__ import annotations

import csv
import io
import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from typing import Any

URLHAUS_CSV_URL = "https://urlhaus.abuse.ch/downloads/csv/"
THREATFOX_API = "https://threatfox-api.abuse.ch/api/v1/"
OTX_SUBSCRIBED = "https://otx.alienvault.com/api/v1/pulses/subscribed"

USER_AGENT = (
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
)

OUT_CSV = os.path.join(os.path.dirname(os.path.abspath(__file__)), "malicious_domains_lookup.csv")
LOCAL_ENV = os.path.join(os.path.dirname(os.path.abspath(__file__)), "ioc_local.env")


def _warn(msg: str) -> None:
    print(f"WARNING: {msg}", file=sys.stderr)


def _load_local_env_file() -> None:
    """Load KEY=value lines into os.environ if ioc_local.env exists (never commit that file)."""
    if not os.path.isfile(LOCAL_ENV):
        return
    try:
        with open(LOCAL_ENV, encoding="utf-8") as handle:
            for raw in handle:
                line = raw.strip()
                if not line or line.startswith("#"):
                    continue
                if "=" not in line:
                    continue
                key, val = line.split("=", 1)
                key = key.strip()
                val = val.strip().strip('"').strip("'")
                if key and val:
                    os.environ[key] = val
    except OSError as exc:
        _warn(f"Could not read {LOCAL_ENV}: {exc}")


def _hostname_from_url(url: str) -> str | None:
    try:
        p = urllib.parse.urlparse(url.strip())
        host = p.hostname
        if not host:
            if "://" not in url and "/" in url:
                p = urllib.parse.urlparse("http://" + url.strip())
                host = p.hostname
        return host.lower() if host else None
    except Exception as exc:  # noqa: BLE001
        _warn(f"URL parse failed for {url!r}: {exc}")
        return None


def fetch_urlhaus_rows() -> list[dict[str, str]]:
    rows_out: list[dict[str, str]] = []
    try:
        req = urllib.request.Request(
            URLHAUS_CSV_URL,
            headers={"User-Agent": USER_AGENT},
            method="GET",
        )
        with urllib.request.urlopen(req, timeout=30) as resp:
            raw = resp.read()
    except Exception as exc:  # noqa: BLE001
        _warn(f"URLhaus download failed: {exc}")
        return rows_out

    try:
        if raw[:2] == b"PK":
            with zipfile.ZipFile(io.BytesIO(raw)) as zf:
                names = zf.namelist()
                inner = "csv.txt" if "csv.txt" in names else names[0]
                text = zf.read(inner).decode("utf-8", errors="replace")
        else:
            text = raw.decode("utf-8", errors="replace")
    except Exception as exc:  # noqa: BLE001
        _warn(f"URLhaus payload unpack/decode failed: {exc}")
        return rows_out

    buf = io.StringIO(text)
    reader = csv.reader(buf)
    for row in reader:
        try:
            if not row or (row[0].strip().startswith("#")):
                continue
            if len(row) < 3:
                _warn(f"URLhaus short row skipped: {row}")
                continue
            url_field = row[2].strip().strip('"')
            host = _hostname_from_url(url_field)
            if not host:
                _warn(f"URLhaus hostname empty for row: {row[:3]}")
                continue
            rows_out.append(
                {
                    "domain": host,
                    "threat_type": "malware_distribution",
                    "feed_source": "urlhaus",
                }
            )
        except Exception as exc:  # noqa: BLE001
            _warn(f"URLhaus row failed: {row!r} ({exc})")
    return rows_out


def fetch_threatfox_rows() -> list[dict[str, str]]:
    rows_out: list[dict[str, str]] = []
    key = os.environ.get("ABUSECH_AUTH_KEY", "").strip()
    if not key:
        _warn("ABUSECH_AUTH_KEY not set; skipping ThreatFox (get a key at https://auth.abuse.ch/).")
        return rows_out

    body = json.dumps({"query": "get_iocs", "days": 7}).encode("utf-8")
    req = urllib.request.Request(
        THREATFOX_API,
        data=body,
        headers={
            "Content-Type": "application/json",
            "Auth-Key": key,
            "User-Agent": USER_AGENT,
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            payload = json.loads(resp.read().decode("utf-8", errors="replace"))
    except urllib.error.HTTPError as exc:
        _warn(f"ThreatFox HTTP error: {exc.code} {exc.reason}")
        return rows_out
    except Exception as exc:  # noqa: BLE001
        _warn(f"ThreatFox request failed: {exc}")
        return rows_out

    if payload.get("query_status") != "ok":
        _warn(f"ThreatFox query_status not ok: {payload.get('query_status')}")
        return rows_out

    data = payload.get("data") or []
    if not isinstance(data, list):
        _warn("ThreatFox data is not a list; skipping.")
        return rows_out

    for item in data:
        try:
            if not isinstance(item, dict):
                _warn(f"ThreatFox non-dict row skipped: {item!r}")
                continue
            ioc_type = str(item.get("ioc_type") or "").lower()
            raw_val = item.get("ioc_value")
            if raw_val is None:
                raw_val = item.get("ioc")
            if not raw_val:
                _warn(f"ThreatFox missing IOC value: {item}")
                continue
            raw_val = str(raw_val).strip()
            threat_type = str(item.get("threat_type") or "unknown")
            domain: str | None
            if ioc_type == "domain":
                domain = raw_val.lower()
            elif ioc_type == "url":
                domain = _hostname_from_url(raw_val)
            else:
                continue
            if not domain:
                _warn(f"ThreatFox could not derive domain from {raw_val!r}")
                continue
            rows_out.append(
                {
                    "domain": domain,
                    "threat_type": threat_type,
                    "feed_source": "threatfox",
                }
            )
        except Exception as exc:  # noqa: BLE001
            _warn(f"ThreatFox row failed: {item!r} ({exc})")
    return rows_out


def fetch_otx_rows() -> list[dict[str, str]]:
    rows_out: list[dict[str, str]] = []
    key = os.environ.get("OTX_API_KEY", "").strip()
    if not key:
        _warn("OTX_API_KEY not set; skipping AlienVault OTX.")
        return rows_out

    next_url: str | None = OTX_SUBSCRIBED
    while next_url:
        req = urllib.request.Request(
            next_url,
            headers={"X-OTX-API-KEY": key, "User-Agent": USER_AGENT},
            method="GET",
        )
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                body = resp.read().decode("utf-8", errors="replace")
        except urllib.error.HTTPError as exc:
            _warn(f"OTX HTTP error: {exc.code} {exc.reason}")
            break
        except Exception as exc:  # noqa: BLE001
            _warn(f"OTX request failed: {exc}")
            break

        try:
            payload: dict[str, Any] = json.loads(body)
        except json.JSONDecodeError as exc:
            _warn(f"OTX JSON decode failed: {exc}")
            break

        results = payload.get("results")
        if not isinstance(results, list):
            _warn("OTX results missing or not a list; stopping pagination.")
            break

        for pulse in results:
            try:
                if not isinstance(pulse, dict):
                    continue
                title = str(pulse.get("name") or pulse.get("title") or "untitled_pulse")
                indicators = pulse.get("indicators") or []
                if not isinstance(indicators, list):
                    continue
                for ind in indicators:
                    if not isinstance(ind, dict):
                        continue
                    itype = str(ind.get("type") or "").lower()
                    if itype not in {"domain", "hostname"}:
                        continue
                    indicator = str(ind.get("indicator") or "").strip().lower()
                    if not indicator:
                        continue
                    rows_out.append(
                        {
                            "domain": indicator,
                            "threat_type": f"otx_pulse:{title}",
                            "feed_source": "alienvault_otx",
                        }
                    )
            except Exception as exc:  # noqa: BLE001
                _warn(f"OTX pulse parse failed: {exc}")

        next_url = payload.get("next") if isinstance(payload.get("next"), str) else None
    return rows_out


def main() -> None:
    _load_local_env_file()
    urlhaus_rows = fetch_urlhaus_rows()
    threatfox_rows = fetch_threatfox_rows()
    otx_rows = fetch_otx_rows()

    merged: dict[str, dict[str, str]] = {}
    order: list[str] = []

    def add_rows(rows: list[dict[str, str]]) -> None:
        for r in rows:
            d = (r.get("domain") or "").strip().lower()
            if not d:
                continue
            if d in merged:
                continue
            merged[d] = {
                "domain": d,
                "threat_type": r.get("threat_type", ""),
                "feed_source": r.get("feed_source", ""),
            }
            order.append(d)

    add_rows(urlhaus_rows)
    add_rows(threatfox_rows)
    add_rows(otx_rows)

    with open(OUT_CSV, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=["domain", "threat_type", "feed_source"])
        writer.writeheader()
        for d in order:
            writer.writerow(merged[d])

    print(f"URLhaus rows collected: {len(urlhaus_rows)}")
    print(f"ThreatFox rows collected: {len(threatfox_rows)}")
    print(f"OTX rows collected: {len(otx_rows)}")
    print(f"Total unique domains after deduplication: {len(order)}")
    print(f"Wrote lookup file: {OUT_CSV}")


if __name__ == "__main__":
    main()
