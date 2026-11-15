"""Build data/urls.csv from public feeds. Nothing is invented: a failed download is reported.

Sources
  phishing: OpenPhish free feed, URLhaus (optional manual file, see --urlhaus-file)
  benign:   Tranco top-N domains (https://<domain>/ plus realistic paths on a random subset)

Run from anywhere:  python build_dataset.py [--tranco-n 50000] [--urlhaus-file path.txt]
"""
import argparse
import csv
import io
import random
import sys
import zipfile
from collections import Counter
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

import requests

from features import registered_domain

HERE = Path(__file__).resolve().parent
DATA_DIR = HERE / "data"

OPENPHISH_URL = "https://openphish.com/feed.txt"
URLHAUS_URL = "https://urlhaus.abuse.ch/downloads/text_online/"
URLHAUS_MANUAL = "https://urlhaus.abuse.ch/browse/  (or https://urlhaus.abuse.ch/api/ for the current feed/API)"
TRANCO_URL = "https://tranco-list.eu/top-1m.csv.zip"
TRANCO_MANUAL = "https://tranco-list.eu/  (download the 'top 1M' CSV, save as data/raw/tranco.csv)"
OPENPHISH_MANUAL = "https://openphish.com/phishing_feeds.html  (save as data/raw/openphish.txt)"

MAX_URL_LEN = 2048
UA = {"User-Agent": "linkguard-dataset-builder/1.0"}

BENIGN_PATHS = [
    "login", "account", "signin", "help", "about", "contact", "products",
    "search?q=news", "blog/2024/update", "support/faq", "en/home", "user/profile",
    "pricing", "careers", "downloads", "cart", "docs/getting-started", "shop/item-12345",
]


def canonicalize(url):
    """lowercase scheme+host, drop fragment. Returns None for anything unusable."""
    u = url.strip()
    if not u or any(c.isspace() for c in u):
        return None
    try:
        p = urlsplit(u)
        host = p.hostname
        port = p.port
    except ValueError:
        return None
    if p.scheme.lower() not in ("http", "https") or not host:
        return None
    if ":" in host:
        host = f"[{host}]"
    netloc = host + (f":{port}" if port else "")
    if "@" in p.netloc:
        netloc = p.netloc.rsplit("@", 1)[0] + "@" + netloc
    out = urlunsplit((p.scheme.lower(), netloc, p.path, p.query, ""))
    return out if len(out) <= MAX_URL_LEN else None


def fetch(url, what, failures, manual):
    try:
        r = requests.get(url, headers=UA, timeout=60)
        r.raise_for_status()
        return r.content
    except Exception as e:  # noqa: BLE001 - report every failure mode the same way
        print(f"[FAIL] {what}: {type(e).__name__}: {e}")
        failures.append((what, url, manual))
        return None


def read_lines(raw):
    return [l.strip() for l in raw.decode("utf-8", "replace").splitlines()
            if l.strip() and not l.startswith("#")]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=str(DATA_DIR / "urls.csv"))
    ap.add_argument("--tranco-n", type=int, default=50000)
    ap.add_argument("--benign-path-frac", type=float, default=0.3)
    ap.add_argument("--urlhaus-file", help="manually downloaded URLhaus list (one URL per line)")
    ap.add_argument("--openphish-file", help="manually downloaded OpenPhish list")
    ap.add_argument("--tranco-file", help="manually downloaded Tranco CSV (rank,domain)")
    ap.add_argument("--seed", type=int, default=42)
    args = ap.parse_args()

    raw_dir = DATA_DIR / "raw"
    raw_dir.mkdir(parents=True, exist_ok=True)
    rng = random.Random(args.seed)
    failures = []
    candidates = []  # (url, label, source)

    # ---- OpenPhish
    if args.openphish_file:
        data = Path(args.openphish_file).read_bytes()
    else:
        data = fetch(OPENPHISH_URL, "OpenPhish", failures, OPENPHISH_MANUAL)
    if data is not None:
        (raw_dir / "openphish.txt").write_bytes(data)
        urls = read_lines(data)
        print(f"[ok] OpenPhish: {len(urls)} URLs")
        candidates += [(u, 1, "openphish") for u in urls]

    # ---- URLhaus
    if args.urlhaus_file:
        data = Path(args.urlhaus_file).read_bytes()
    else:
        data = fetch(URLHAUS_URL, "URLhaus", failures, URLHAUS_MANUAL)
    if data is not None:
        (raw_dir / "urlhaus.txt").write_bytes(data)
        urls = read_lines(data)
        print(f"[ok] URLhaus: {len(urls)} URLs")
        candidates += [(u, 1, "urlhaus") for u in urls]

    # ---- Tranco
    domains = []
    if args.tranco_file:
        text = Path(args.tranco_file).read_text(encoding="utf-8", errors="replace")
    else:
        data = fetch(TRANCO_URL, "Tranco", failures, TRANCO_MANUAL)
        text = None
        if data is not None:
            try:
                with zipfile.ZipFile(io.BytesIO(data)) as z:
                    text = z.read(z.namelist()[0]).decode("utf-8", "replace")
            except Exception as e:  # noqa: BLE001
                print(f"[FAIL] Tranco zip unreadable: {e}")
                failures.append(("Tranco", TRANCO_URL, TRANCO_MANUAL))
    if text is not None:
        (raw_dir / "tranco.csv").write_text(text, encoding="utf-8")
        for row in csv.reader(io.StringIO(text)):
            if len(row) >= 2 and row[1].strip():
                domains.append(row[1].strip().lower())
            if len(domains) >= args.tranco_n:
                break
        print(f"[ok] Tranco: {len(domains)} domains")
        for d in domains:
            path = "/" + rng.choice(BENIGN_PATHS) if rng.random() < args.benign_path_frac else "/"
            candidates.append((f"https://{d}{path}", 0, "tranco"))

    # ---- canonicalize + dedupe
    seen, rows, dropped_invalid, dropped_dupe = set(), [], 0, 0
    for url, label, source in candidates:
        c = canonicalize(url)
        if c is None:
            dropped_invalid += 1
            continue
        if c in seen:
            dropped_dupe += 1
            continue
        seen.add(c)
        host = urlsplit(c).hostname or ""
        rows.append((c, label, source, registered_domain(host)))

    if failures:
        print("\n=== DOWNLOADS THAT FAILED (not replaced with invented data) ===")
        for what, url, manual in failures:
            print(f"- {what}: {url}\n    manual download: {manual}")
    if not any(r[1] == 1 for r in rows) or not any(r[1] == 0 for r in rows):
        print("\nERROR: need at least one phishing and one benign source; nothing written.")
        sys.exit(1)

    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open("w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["url", "label", "source", "registered_domain"])
        w.writerows(rows)

    labels = Counter(r[1] for r in rows)
    print(f"\nWrote {out}")
    print(f"dropped: {dropped_invalid} invalid/too long (>{MAX_URL_LEN}), {dropped_dupe} duplicates")
    print(f"total rows: {len(rows)}")
    print(f"class balance: phishing(1)={labels[1]}  benign(0)={labels[0]}  "
          f"phishing share={labels[1] / len(rows):.4%}")
    print("rows per source:", dict(Counter(r[2] for r in rows)))
    print("unique registered domains:", len({r[3] for r in rows}),
          "| phishing:", len({r[3] for r in rows if r[1] == 1}),
          "| benign:", len({r[3] for r in rows if r[1] == 0}))
    both = {r[3] for r in rows if r[1] == 1} & {r[3] for r in rows if r[1] == 0}
    print("registered domains appearing in BOTH classes:", len(both))


if __name__ == "__main__":
    main()
