"""Builds the known-malware-link FINGERPRINT pieces the app checks on demand.

Source: URLhaus (abuse.ch). Only links that are ONLINE and serving malware
right now are used, and only exact links (never whole websites: many
entries sit on hacked or shared hosts).

Output (served by GitHub Pages from this repository):
  <out>/<abc>.txt   4,096 files, one per first-3-hex prefix; each line is
                    the SHA-256 (hex) of one normalised malware link.
                    Every file is written, even when empty, so a missing
                    file always means "something is wrong", never "clean".
  <out>/meta.json   when it was built and how many fingerprints.

No readable link is published, and the phone never downloads the list:
for a link it can't judge, it fetches only the one ~1 KB piece for that
link's prefix and compares fingerprints itself (MalwareLinks.kt).

normalise() MUST stay identical to UrlAnalyzer.normalizeUrl() in the
VajrAksha app; the app's unit tests check a shared test vector:
  normalise("HTTP://Files.Example-Host.com/u/payload.bin#x") has SHA-256
  9b73bef44a2dc764dce0d800567611ddde7b8f5a28ee4dc4b63d0f81b82aa1b2

Needs ABUSECH_AUTH_KEY (free key from https://auth.abuse.ch/).
Optional URLHAUS_EXPORT_URL to override the export address ({key} is replaced).
Usage: python -I tools/build_urlhaus_blocklist.py <output folder>
"""
import csv
import hashlib
import io
import json
import os
import sys
import urllib.request
import zipfile
from datetime import datetime, timezone
from urllib.parse import urlsplit

DEFAULT_EXPORT = "https://urlhaus-api.abuse.ch/v2/files/exports/{key}/recent.csv"
MAX_URLS = 100000
MAX_URL_LEN = 2048
PREFIX_LENGTH = 3

# Home pages that are never published, whatever the source says: a
# poisoned or mistaken entry for one of these would put a false red warning
# on a page Indian users rely on. Only the bare home page is protected;
# deeper links on these hosts ARE published, because malware is often
# hosted on shared sites (Google Drive, Facebook, hacked .edu/.gov pages).
PROTECTED_HOME_HOSTS = {
    "google.com", "youtube.com", "whatsapp.com", "facebook.com", "instagram.com",
    "sbi.co.in", "onlinesbi.sbi", "rbi.org.in", "npci.org.in", "uidai.gov.in",
    "irctc.co.in", "incometax.gov.in", "cybercrime.gov.in", "india.gov.in", "wikipedia.org",
}


def normalise(url):
    """Same rule as UrlAnalyzer.normalizeUrl (Kotlin)."""
    no_fragment = url.strip().split("#", 1)[0]
    scheme_end = no_fragment.find("://")
    if scheme_end < 0:
        return no_fragment.rstrip("/")
    after = no_fragment[scheme_end + 3:]
    ends = [i for i in (after.find("/"), after.find("?")) if i >= 0]
    host_end = min(ends) if ends else len(after)
    head = no_fragment[: scheme_end + 3 + host_end].lower()
    return (head + after[host_end:]).rstrip("/")


def fingerprint(url):
    return hashlib.sha256(normalise(url).encode("utf-8")).hexdigest()


def protected(url):
    """True only for the bare home page of a protected host."""
    parts = urlsplit(url)
    host = (parts.hostname or "").lower()
    if host.startswith("www."):
        host = host[4:]
    return host in PROTECTED_HOME_HOSTS and parts.path in ("", "/") and not parts.query


def download(url):
    req = urllib.request.Request(url, headers={"User-Agent": "VajrAksha-list-builder"})
    with urllib.request.urlopen(req, timeout=60) as r:
        data = r.read(100_000_000)
    if data[:2] == b"PK":  # zipped export
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            data = z.read(z.namelist()[0])
    return data.decode("utf-8", errors="replace")


def parse(text):
    """Online http/https links, in export order (newest first)."""
    header = None
    rows = []
    for line in text.splitlines():
        if not line.strip():
            continue
        if line.startswith("#"):
            cand = line.lstrip("# ").strip()
            if cand.startswith("id,") or "url_status" in cand:
                header = next(csv.reader([cand]))
            continue
        rows.append(line)
    if header is None:
        header = ["id", "dateadded", "url", "url_status", "last_online", "threat", "tags", "urlhaus_link", "reporter"]
    out = []
    for rec in csv.reader(rows):
        row = dict(zip(header, rec))
        url = (row.get("url") or "").strip()
        status = (row.get("url_status") or "").strip().lower()
        if status and status != "online":
            continue
        if not url.lower().startswith(("http://", "https://")) or len(url) > MAX_URL_LEN:
            continue
        out.append(url)
    return out


def build_pieces(urls):
    """{prefix: sorted fingerprints} for all 4,096 prefixes."""
    pieces = {format(i, "03x"): set() for i in range(16 ** PREFIX_LENGTH)}
    for url in urls:
        fp = fingerprint(url)
        pieces[fp[:PREFIX_LENGTH]].add(fp)
    return {k: sorted(v) for k, v in pieces.items()}


def main():
    key = os.environ.get("ABUSECH_AUTH_KEY", "").strip()
    if not key:
        print("ABUSECH_AUTH_KEY not set; nothing built.")
        return 0
    out_dir = sys.argv[1]
    export = os.environ.get("URLHAUS_EXPORT_URL", DEFAULT_EXPORT).replace("{key}", key)
    newest = [u for u in dict.fromkeys(parse(download(export))) if not protected(u)][:MAX_URLS]
    if len(newest) < 50:
        print(f"Only {len(newest)} links parsed; refusing to publish a suspiciously small list.")
        return 1
    pieces = build_pieces(newest)
    os.makedirs(out_dir, exist_ok=True)
    for prefix, fps in pieces.items():
        with open(os.path.join(out_dir, prefix + ".txt"), "w", encoding="ascii", newline="\n") as f:
            f.write("".join(fp + "\n" for fp in fps))
    total = sum(len(v) for v in pieces.values())
    with open(os.path.join(out_dir, "meta.json"), "w", encoding="utf-8") as f:
        json.dump({
            "generated": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "source": "URLhaus by abuse.ch (online malware URLs), SHA-256 fingerprints only",
            "fingerprints": total,
            "pieces": len(pieces),
        }, f, separators=(",", ":"))
    print(f"Wrote {total} fingerprints in {len(pieces)} pieces to {out_dir}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
