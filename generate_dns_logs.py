# pip3 install --upgrade pip
# This script uses only the Python 3 standard library (no extra packages).

from __future__ import annotations

import random
import struct
from collections import Counter
from datetime import date, datetime, timedelta
from pathlib import Path


OUTPUT = Path(__file__).resolve().parent / "dns_logs.txt"

NORMAL_COUNT = 35_000
DGA_COUNT = 7_500
FAST_FLUX_COUNT = 5_000
PHISHING_COUNT = 2_500
TOTAL = 50_000

VOWELS = set("aeiou")

LEGIT_DOMAINS = [
    "google.com",
    "github.com",
    "netflix.com",
    "spotify.com",
    "stackoverflow.com",
    "cloudflare.com",
    "amazon.com",
    "microsoft.com",
    "apple.com",
    "dropbox.com",
    "reddit.com",
    "twitter.com",
    "facebook.com",
    "instagram.com",
    "linkedin.com",
    "wikipedia.org",
    "mozilla.org",
    "adobe.com",
    "salesforce.com",
    "oracle.com",
    "ibm.com",
    "cisco.com",
    "zoom.us",
    "slack.com",
    "twilio.com",
    "shopify.com",
    "ebay.com",
    "walmart.com",
    "target.com",
    "bestbuy.com",
    "nytimes.com",
    "bbc.com",
    "reuters.com",
    "bloomberg.com",
    "digicert.com",
    "akamai.com",
    "fastly.com",
    "nginx.org",
    "docker.com",
    "kubernetes.io",
    "tensorflow.org",
    "python.org",
    "golang.org",
    "rust-lang.org",
    "nodejs.org",
    "npmjs.com",
    "stripe.com",
    "square.com",
    "intuit.com",
    "yahoo.com",
]

FAST_FLUX_DOMAINS = [
    "cdn-update-verify.net",
    "security-patch-live.com",
    "malwarebytes-fake-update.org",
    "windows-defender-scanner.net",
    "flash-player-update-required.biz",
    "chrome-extension-force.info",
    "ssl-cert-renew-urgent.com",
    "billing-portal-secure.net",
    "invoice-download-host.org",
    "covid-tracker-map-update.com",
    "vpn-client-patch.net",
    "adobe-reader-patch.biz",
    "java-runtime-hotfix.org",
    "dns-refresh-service.info",
    "router-firmware-check.net",
    "banking-session-timeout.com",
    "crypto-wallet-sync.org",
    "smtp-relay-backup.net",
    "telemetry-ingest-node.com",
    "cdn-edge-rotate-fast.net",
]

BRANDS = [
    "paypal",
    "netflix",
    "amazon",
    "microsoft",
    "apple",
    "google",
    "bankofamerica",
]

PHISHING_TEMPLATES = [
    "secure-{brand}-login.ru",
    "{brand}-account-verify.xyz",
    "{brand}-security-update.cc",
    "support-{brand}-helpdesk.net",
]


def _stable_ip_for_domain(domain: str) -> str:
    h = abs(hash(domain)) % (256**3)
    b = struct.pack(">I", h)[1:]
    return "10." + ".".join(str(x) for x in b)


def _random_client_ip(rng: random.Random) -> str:
    return f"192.168.{rng.randint(1, 254)}.{rng.randint(1, 254)}"


def _random_public_ip(rng: random.Random) -> str:
    a = rng.choice([198, 203])
    b = 51 if a == 198 else 0
    c = rng.randint(0, 255)
    d = rng.randint(1, 254)
    if a == 203:
        b = 113
    return f"{a}.{b}.{c}.{d}"


def _has_vowel_cluster(s: str) -> bool:
    prev_v = False
    for ch in s.lower():
        v = ch in VOWELS
        if v and prev_v:
            return True
        prev_v = v
    return False


def _random_dga_label(rng: random.Random, length: int) -> str:
    """Build a pseudo-random label with digits, at most one vowel, no vowel clusters."""
    consonants = "bcdfghjklmnpqrstvwxyz0123456789"
    vowel_slot = rng.randint(0, length - 1)
    chars: list[str] = []
    for i in range(length):
        if i == vowel_slot:
            chars.append(rng.choice("aeiou"))
        else:
            chars.append(rng.choice(consonants))
    if not any(c.isdigit() for c in chars):
        pos = rng.choice([i for i, c in enumerate(chars) if c not in VOWELS])
        chars[pos] = rng.choice("0123456789")
    s = "".join(chars)
    if _has_vowel_cluster(s):
        return _random_dga_label(rng, length)
    return s


def _build_dga_domains(rng: random.Random) -> list[str]:
    tlds = [".com", ".net", ".org", ".info", ".biz"]
    out: list[str] = []
    seen: set[str] = set()
    while len(out) < 500:
        lbl_len = rng.randint(10, 16)
        label = _random_dga_label(rng, lbl_len)
        fqdn = label + rng.choice(tlds)
        if fqdn not in seen:
            seen.add(fqdn)
            out.append(fqdn)
    return out


def _weighted_timestamp(rng: random.Random, day: date) -> datetime:
    start = datetime(day.year, day.month, day.day, 0, 0, 0)
    weights = []
    for h in range(24):
        if 9 <= h <= 18:
            weights.append(5.0)
        elif 7 <= h <= 8 or 19 <= h <= 22:
            weights.append(2.0)
        else:
            weights.append(1.0)
    hour = rng.choices(range(24), weights=weights, k=1)[0]
    minute = rng.randint(0, 59)
    second = rng.randint(0, 59)
    return start + timedelta(hours=hour, minutes=minute, seconds=second)


def _format_line(ts: datetime, client: str, query: str, answer: str, ttl: int) -> str:
    ts_s = ts.strftime("%Y-%m-%d %H:%M:%S")
    return f"{ts_s} CLIENT={client} QUERY={query} TYPE=A ANSWER={answer} TTL={ttl}"


def main() -> None:
    if len(LEGIT_DOMAINS) != 50:
        raise RuntimeError("LEGIT_DOMAINS must contain exactly 50 domains")

    today = date.today()
    seed = int(today.strftime("%Y%m%d"))
    rng = random.Random(seed)

    legit_ips = {d: _stable_ip_for_domain(d) for d in LEGIT_DOMAINS}
    dga_domains = _build_dga_domains(rng)

    records: list[tuple[datetime, str, str, str, int, str]] = []

    for _ in range(NORMAL_COUNT):
        dom = rng.choice(LEGIT_DOMAINS)
        ts = _weighted_timestamp(rng, today)
        ttl = rng.randint(300, 3600)
        records.append(
            (ts, _random_client_ip(rng), dom, legit_ips[dom], ttl, "normal")
        )

    dga_ips: dict[str, str] = {}
    for _ in range(DGA_COUNT):
        dom = rng.choice(dga_domains)
        if dom not in dga_ips:
            dga_ips[dom] = _random_public_ip(rng)
        ts = _weighted_timestamp(rng, today)
        ttl = rng.randint(30, 120)
        records.append((ts, _random_client_ip(rng), dom, dga_ips[dom], ttl, "dga"))

    per_domain_seed = 25
    for dom in FAST_FLUX_DOMAINS:
        seen_ips: set[str] = set()
        while len(seen_ips) < per_domain_seed:
            ip = _random_public_ip(rng)
            if ip in seen_ips:
                continue
            seen_ips.add(ip)
            ts = _weighted_timestamp(rng, today)
            ttl = rng.randint(10, 60)
            records.append((ts, _random_client_ip(rng), dom, ip, ttl, "fast_flux"))

    ff_remaining = FAST_FLUX_COUNT - per_domain_seed * len(FAST_FLUX_DOMAINS)
    for _ in range(ff_remaining):
        dom = rng.choice(FAST_FLUX_DOMAINS)
        ip = _random_public_ip(rng)
        ts = _weighted_timestamp(rng, today)
        ttl = rng.randint(10, 60)
        records.append((ts, _random_client_ip(rng), dom, ip, ttl, "fast_flux"))

    phishing_endpoints: dict[str, str] = {}
    for _ in range(PHISHING_COUNT):
        brand = rng.choice(BRANDS)
        pat = rng.choice(PHISHING_TEMPLATES)
        fqdn = pat.format(brand=brand)
        if fqdn not in phishing_endpoints:
            phishing_endpoints[fqdn] = _random_public_ip(rng)
        ts = _weighted_timestamp(rng, today)
        ttl = rng.randint(200, 400)
        records.append(
            (ts, _random_client_ip(rng), fqdn, phishing_endpoints[fqdn], ttl, "phishing")
        )

    if len(records) != TOTAL:
        raise RuntimeError(f"Expected {TOTAL} records, got {len(records)}")

    rng.shuffle(records)

    lines = [_format_line(ts, c, q, a, ttl) for ts, c, q, a, ttl, _ in records]
    OUTPUT.write_text("\n".join(lines) + "\n", encoding="utf-8")

    size_mb = OUTPUT.stat().st_size / (1024 * 1024)
    cats = Counter(cat for *_, cat in records)
    print(f"Total records written: {len(lines)}")
    print(f"Counts — normal: {cats['normal']}, dga: {cats['dga']}, fast_flux: {cats['fast_flux']}, phishing: {cats['phishing']}")
    print(f"File size: {size_mb:.2f} MB")
    print(f"Output: {OUTPUT}")


if __name__ == "__main__":
    main()
