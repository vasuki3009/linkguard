"""Build data/urls.csv from public feeds. Nothing is invented: a failed download is reported.

Phishing : OpenPhish, URLhaus (optional manual file), Phishing.Database (ACTIVE links)
Benign   : Cisco Umbrella top-1M (hostnames incl. subdomains), a subset of Tranco root domains,
           and "hard negatives": Umbrella hostnames under hosting platforms (github.io, ...).
Groups   : registered_domain uses tldextract WITH private suffixes, so x.pages.dev, x.github.io,
           x.blogspot.com are each their own group.
Caps     : <= MAX_PER_DOMAIN phishing URLs per registered domain; all phishing URLs on
           private-suffix hosting platforms together are capped at 5% of the phishing class.

Run:  python build_dataset.py            (see --help for manual-file flags)
"""
import argparse
import csv
import io
import json
import random
import sys
import zipfile
from collections import Counter, defaultdict
from pathlib import Path
from urllib.parse import urlsplit

import requests

from features import _EXTRACT, canonicalize_url, registered_domain

HERE = Path(__file__).resolve().parent
DATA_DIR = HERE / "data"
STATS_OUT = HERE / "models" / "v1_controls" / "data_stats.json"

SOURCES = {
    "openphish": ("https://openphish.com/feed.txt",
                  "https://openphish.com/phishing_feeds.html (save as data/raw/openphish.txt)"),
    "urlhaus": ("https://urlhaus.abuse.ch/downloads/text_online/",
                "https://urlhaus.abuse.ch/api/ (the old text_online feed returns 410 Gone); "
                "pass the file with --urlhaus-file"),
    "phishingdb": ("https://raw.githubusercontent.com/mitchellkrogza/Phishing.Database/master/"
                   "phishing-links-ACTIVE.txt",
                   "https://github.com/mitchellkrogza/Phishing.Database (phishing-links-ACTIVE.txt)"),
    "umbrella": ("https://s3-us-west-1.amazonaws.com/umbrella-static/top-1m.csv.zip",
                 "https://s3-us-west-1.amazonaws.com/umbrella-static/top-1m.csv.zip (save, pass --umbrella-file)"),
    "tranco": ("https://tranco-list.eu/top-1m.csv.zip",
               "https://tranco-list.eu/ (save CSV, pass --tranco-file)"),
}
MAX_URL_LEN = 2048
UA = {"User-Agent": "linkguard-dataset-builder/1.0"}
HOSTING_PLATFORMS = ("github.io", "vercel.app", "netlify.app", "pages.dev", "blogspot.com")
HOSTING_CAP_FRACTION = 0.05

BENIGN_PATHS = [
    "about", "login", "account", "signin", "contact", "pricing", "careers", "help",
    "products?id=123", "products?id=48", "blog/{slug}", "blog/{slug}", "news/{slug}",
    "docs/{slug}", "support/{slug}", "search?q={slug}", "user/{n}", "item/{n}",
    "en/home", "shop/{slug}",
]
SLUG_WORDS = ["welcome", "update", "guide", "release", "notes", "summer", "sale", "review",
              "how-to", "getting-started", "faq", "team", "story", "overview", "tips"]


def canonicalize(url):
    """Filter + canonicalize via the shared features.canonicalize_url (same code path as serving).

    Only URLs that already carry an http(s) scheme are accepted (we never invent a scheme for feed
    data). userinfo is KEPT in the stored URL so extract_features still sees the '@' flags.
    """
    u = url.strip()
    if not u or any(c.isspace() for c in u):
        return None
    try:
        p = urlsplit(u)
        if p.scheme.lower() not in ("http", "https") or not p.hostname:
            return None
    except ValueError:
        return None
    out = canonicalize_url(u, strip_userinfo=False)
    return out if len(out) <= MAX_URL_LEN else None


def fetch(name, failures):
    url, manual = SOURCES[name]
    try:
        r = requests.get(url, headers=UA, timeout=180)
        r.raise_for_status()
        return r.content
    except Exception as e:  # noqa: BLE001
        print(f"[FAIL] {name}: {type(e).__name__}: {e}")
        failures.append((name, url, manual))
        return None


def read_lines(raw):
    return [l.strip() for l in raw.decode("utf-8", "replace").splitlines()
            if l.strip() and not l.startswith("#")]


def read_ranked_zip_or_csv(raw_bytes):
    try:
        with zipfile.ZipFile(io.BytesIO(raw_bytes)) as z:
            text = z.read(z.namelist()[0]).decode("utf-8", "replace")
    except zipfile.BadZipFile:
        text = raw_bytes.decode("utf-8", "replace")
    out = []
    for row in csv.reader(io.StringIO(text)):
        if len(row) >= 2 and row[1].strip():
            out.append(row[1].strip().lower())
    return out


def benign_url(host, rng, https_p, path_p):
    scheme = "https" if rng.random() < https_p else "http"
    path = "/"
    if rng.random() < path_p:
        t = rng.choice(BENIGN_PATHS)
        path = "/" + t.format(slug=rng.choice(SLUG_WORDS) + "-" + rng.choice(SLUG_WORDS),
                              n=rng.randint(1, 99999))
    return f"{scheme}://{host}{path}"


def ext_info(url_or_host, is_host=False):
    host = url_or_host if is_host else (urlsplit(url_or_host).hostname or "")
    ext = _EXTRACT(host)
    return ext.is_private, bool(ext.subdomain)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=str(DATA_DIR / "urls.csv"))
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--stats-out", default=str(STATS_OUT))
    ap.add_argument("--max-phishing", type=int, default=8000)
    ap.add_argument("--max-per-domain", type=int, default=20, help="phishing URLs per registered domain")
    ap.add_argument("--umbrella-sample", type=int, default=14000)
    ap.add_argument("--umbrella-pool", type=int, default=200000, help="sample from Umbrella top-N")
    ap.add_argument("--hard-negatives", type=int, default=3000)
    ap.add_argument("--tranco-sample", type=int, default=8000)
    ap.add_argument("--tranco-pool", type=int, default=50000)
    ap.add_argument("--benign-https", type=float, default=0.8, help="share of benign URLs using https")
    ap.add_argument("--benign-path-frac", type=float, default=0.4)
    for n in ("openphish", "urlhaus", "phishingdb", "umbrella", "tranco"):
        ap.add_argument(f"--{n}-file", help=f"manually downloaded {n} file")
    args = ap.parse_args()

    raw_dir = DATA_DIR / "raw"
    raw_dir.mkdir(parents=True, exist_ok=True)
    rng = random.Random(args.seed)
    failures, notes = [], {}

    def get(name):
        f = getattr(args, f"{name}_file")
        data = Path(f).read_bytes() if f else fetch(name, failures)
        if data is not None:
            suffix = ".zip" if name in ("umbrella", "tranco") else ".txt"
            (raw_dir / f"{name}{suffix}").write_bytes(data)
        return data

    # ------------------------------------------------------------------ phishing
    raw_phish = {}
    for name in ("openphish", "urlhaus", "phishingdb"):
        data = get(name)
        if data is None:
            continue
        lines = read_lines(data)
        raw_phish[name] = lines
        print(f"[ok] {name}: {len(lines)} lines")

    seen, per_source_clean = set(), Counter()
    phish = []  # (url, source, registered_domain, is_private)
    dropped_invalid = dropped_dupe = 0
    for name, lines in raw_phish.items():
        for u in lines:
            c = canonicalize(u)
            if c is None:
                dropped_invalid += 1
                continue
            if c in seen:
                dropped_dupe += 1
                continue
            seen.add(c)
            host = urlsplit(c).hostname or ""
            priv, _ = ext_info(host, is_host=True)
            phish.append((c, name, registered_domain(host), priv))
            per_source_clean[name] += 1
    print(f"phishing after canonicalize+dedupe: {len(phish)} {dict(per_source_clean)} "
          f"(dropped {dropped_invalid} non-http(s)/invalid/too long, {dropped_dupe} duplicates)")
    notes["phishing_after_dedupe_by_source"] = dict(per_source_clean)

    # per-registered-domain cap (keeps one huge domain from dominating), seeded shuffle
    rng.shuffle(phish)
    by_dom, kept = defaultdict(int), []
    for row in phish:
        if by_dom[row[2]] < args.max_per_domain:
            by_dom[row[2]] += 1
            kept.append(row)
    notes["phishing_after_per_domain_cap"] = len(kept)

    # hosting-platform cap: all private-suffix hosts together <= 5% of the final phishing class
    non_host = [r for r in kept if not r[3]]
    host_rows = [r for r in kept if r[3]]
    n_non = min(len(non_host), int(args.max_phishing * (1 - HOSTING_CAP_FRACTION)))
    allowed_host = int(n_non * HOSTING_CAP_FRACTION / (1 - HOSTING_CAP_FRACTION))
    # openphish/urlhaus rows are preferred over the bulk list when we must drop rows
    pri = {"openphish": 0, "urlhaus": 0, "phishingdb": 1}
    non_host.sort(key=lambda r: pri[r[1]])  # stable: already shuffled inside each priority
    phish_final = non_host[:n_non] + host_rows[:allowed_host]
    notes["hosting_rows_available"] = len(host_rows)
    notes["hosting_rows_kept"] = min(len(host_rows), allowed_host)
    print(f"phishing kept: {len(phish_final)} (hosting-platform rows {min(len(host_rows), allowed_host)} "
          f"of {len(host_rows)} available, cap {HOSTING_CAP_FRACTION:.0%})")

    # ------------------------------------------------------------------ benign
    umb_raw, tr_raw = get("umbrella"), get("tranco")
    umb_hosts = read_ranked_zip_or_csv(umb_raw) if umb_raw else []
    tr_hosts = read_ranked_zip_or_csv(tr_raw) if tr_raw else []
    print(f"[ok] umbrella hosts: {len(umb_hosts)} | tranco domains: {len(tr_hosts)}")

    benign_hosts = []  # (host, source)
    if umb_hosts:
        pool = umb_hosts[:args.umbrella_pool]
        benign_hosts += [(h, "umbrella") for h in rng.sample(pool, min(args.umbrella_sample, len(pool)))]
        hosting = [h for h in umb_hosts
                   if any(h == p or h.endswith("." + p) for p in HOSTING_PLATFORMS) and h not in HOSTING_PLATFORMS]
        notes["umbrella_hosting_hostnames_available"] = len(hosting)
        benign_hosts += [(h, "umbrella_hosting") for h in rng.sample(hosting, min(args.hard_negatives, len(hosting)))]
        print(f"hard negatives available in Umbrella under {HOSTING_PLATFORMS}: {len(hosting)}")
    if tr_hosts:
        pool = tr_hosts[:args.tranco_pool]
        benign_hosts += [(h, "tranco") for h in rng.sample(pool, min(args.tranco_sample, len(pool)))]

    benign, seen_b = [], set()
    for host, source in benign_hosts:
        c = canonicalize(benign_url(host, rng, args.benign_https, args.benign_path_frac))
        if c is None or c in seen_b or c in seen:
            continue
        seen_b.add(c)
        benign.append((c, source, registered_domain(urlsplit(c).hostname or "")))

    # ------------------------------------------------------------------ write
    if failures:
        print("\n=== DOWNLOADS THAT FAILED (continuing with the others; nothing invented) ===")
        for name, url, manual in failures:
            print(f"- {name}: {url}\n    manual: {manual}")
    if not phish_final or not benign:
        sys.exit("ERROR: need at least one phishing and one benign source; nothing written.")

    rows = [(u, 1, s, d) for u, s, d, _ in phish_final] + [(u, 0, s, d) for u, s, d in benign]
    rng.shuffle(rows)
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open("w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["url", "label", "source", "registered_domain"])
        w.writerows(rows)

    # ------------------------------------------------------------------ stats (printed BEFORE training)
    stats = {"notes": notes, "failed_downloads": [f[0] for f in failures]}
    print(f"\nWrote {out}\ntotal rows: {len(rows)}")
    for label, name in ((1, "phishing"), (0, "benign")):
        cls = [r for r in rows if r[1] == label]
        src = Counter(r[2] for r in cls)
        doms = Counter(r[3] for r in cls)
        sub = sum(ext_info(r[0])[1] for r in cls) / len(cls)
        https = sum(r[0].startswith("https://") for r in cls) / len(cls)
        path = sum(len(urlsplit(r[0]).path) > 1 or bool(urlsplit(r[0]).query) for r in cls) / len(cls)
        stats[name] = {"rows": len(cls), "rows_per_source": dict(src),
                       "unique_registered_domains": len(doms),
                       "fraction_with_subdomain": round(sub, 4), "fraction_https": round(https, 4),
                       "fraction_with_path_or_query": round(path, 4),
                       "top10_registered_domains": doms.most_common(10)}
        print(f"\n[{name}] rows={len(cls)}  sources={dict(src)}")
        print(f"  unique registered domains: {len(doms)}")
        print(f"  fraction with subdomain: {sub:.3f} | https: {https:.3f} | has path/query: {path:.3f}")
        print(f"  top 10 registered domains: {doms.most_common(10)}")
    both = {r[3] for r in rows if r[1] == 1} & {r[3] for r in rows if r[1] == 0}
    stats["registered_domains_in_both_classes"] = len(both)
    stats["targets_met"] = {"phishing>=5000": stats["phishing"]["rows"] >= 5000,
                            "benign>=20000": stats["benign"]["rows"] >= 20000}
    print(f"\nregistered domains in BOTH classes: {len(both)} | targets: {stats['targets_met']}")
    stats_out = Path(args.stats_out)
    stats_out.parent.mkdir(parents=True, exist_ok=True)
    stats_out.write_text(json.dumps(stats, indent=2), encoding="utf-8")


if __name__ == "__main__":
    main()
