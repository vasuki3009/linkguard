"""Single source of truth for URL features.

The SAME function is meant to be used for training (train.py) and serving.
Only the URL string is inspected: no network calls (no DNS/WHOIS/HTTP).
"""
import ipaddress
import math
import re
from collections import Counter
from urllib.parse import urlsplit, urlunsplit

import tldextract

# Offline: bundled public-suffix snapshot, no fetch, no disk cache. Private suffixes ON, so
# x.pages.dev / x.github.io / x.blogspot.com are each their own registered domain (and group).
_EXTRACT = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None, include_psl_private_domains=True)

SUSPICIOUS_KEYWORDS = ("login", "secure", "verify", "account", "update", "bank")

RISKY_TLDS = frozenset({
    "tk", "ml", "ga", "cf", "gq", "xyz", "top", "click", "link", "win", "loan",
    "online", "site", "club", "icu", "buzz", "cyou", "rest", "work", "zip",
    "mov", "monster", "cfd", "sbs", "bond", "support",
})

# brand keyword -> registered domains that legitimately own it
BRANDS = {
    "google": {"google.com", "google.co.in", "google.co.uk", "goo.gl"},
    "paypal": {"paypal.com"},
    "amazon": {"amazon.com", "amazon.in", "amazon.co.uk", "amazon.de", "amazonaws.com"},
    "microsoft": {"microsoft.com", "live.com", "office.com", "microsoftonline.com"},
    "apple": {"apple.com", "icloud.com"},
    "facebook": {"facebook.com", "fb.com"},
    "sbi": {"sbi.co.in", "onlinesbi.sbi", "onlinesbi.com"},
    "hdfc": {"hdfc.com", "hdfcbank.com"},
    "hdfcbank": {"hdfcbank.com"},
    "icici": {"icicibank.com", "icici.com"},
    "icicibank": {"icicibank.com"},
    "netflix": {"netflix.com"},
    "instagram": {"instagram.com"},
    "whatsapp": {"whatsapp.com", "whatsapp.net"},
    "linkedin": {"linkedin.com"},
}

_SPECIAL_CHARS = "@_=?&%#+~$!*,;"
_SCHEME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.\-]*://")
_NON_ALPHA = re.compile(r"[^a-z]+")

FEATURE_NAMES = [
    "url_length", "host_length", "path_length", "query_length", "path_depth",
    "num_dots", "host_hyphens", "host_digits", "host_digit_ratio",
    "special_chars", "subdomain_count", "is_ip_host", "has_at_symbol",
    "has_userinfo", "has_port", "has_punycode", "is_https", "tld_risk",
    "suspicious_keyword_count", "brand_in_subdomain_mismatch",
    "brand_in_registered_mismatch", "host_entropy",
]


def split_url(url):
    """Return (scheme, host, path, query, netloc). Never raises; bad input gives empty fields."""
    u = (url or "").strip()
    has_scheme = bool(_SCHEME_RE.match(u))
    try:
        p = urlsplit(u if has_scheme else "http://" + u)
        host = (p.hostname or "").rstrip(".")
        scheme = p.scheme.lower() if has_scheme else ""
        return scheme, host, p.path, p.query, p.netloc
    except ValueError:
        return "", "", "", "", ""


def is_ip_host(host):
    """True for IPv4/IPv6 literals and for integer/hex-encoded IPv4 hosts."""
    if not host:
        return False
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        pass
    if re.fullmatch(r"\d{8,10}", host) or re.fullmatch(r"0x[0-9a-f]{1,8}", host):
        return True
    return False


def registered_domain(host):
    """eTLD+1 of a host (the host itself for IPs or hosts without a known suffix)."""
    if not host or is_ip_host(host):
        return host
    ext = _EXTRACT(host)
    if ext.suffix and ext.domain:
        return f"{ext.domain}.{ext.suffix}"
    return host


def _entropy(s):
    if not s:
        return 0.0
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in Counter(s).values())


def _brand_mismatch(tokens, registered):
    for t in tokens:
        real = BRANDS.get(t)
        if real is not None and registered not in real:
            return 1
    return 0


def canonicalize_url(url, strip_userinfo=True):
    """The ONE canonical form used by training (build_dataset.py), serving (app.py) and features.

    - add http:// if there is no scheme; lowercase scheme and host; drop a trailing dot on the host
    - drop the fragment; drop the default port (:80 for http, :443 for https)
    - empty path becomes "/"
    - strip user:pass@ (unless strip_userinfo=False, used when STORING dataset URLs so that
      extract_features can still see the original '@' flags)
    Unparseable input is returned stripped but otherwise unchanged. Idempotent.
    """
    u = (url or "").strip()
    if not u:
        return u
    if not _SCHEME_RE.match(u):
        u = "http://" + u
    try:
        p = urlsplit(u)
        host = p.hostname
        port = p.port
    except ValueError:
        return u
    if not host:
        return u
    scheme = p.scheme.lower()
    host = host.rstrip(".")
    if ":" in host:
        host = f"[{host}]"
    default = (scheme == "http" and port == 80) or (scheme == "https" and port == 443)
    netloc = host if port is None or default else f"{host}:{port}"
    if not strip_userinfo and "@" in p.netloc:
        netloc = p.netloc.rsplit("@", 1)[0] + "@" + netloc
    return urlunsplit((scheme, netloc, p.path or "/", p.query, ""))


def extract_features(url):
    """url -> dict of numeric features in FEATURE_NAMES order (always on the canonical URL)."""
    original = url or ""
    has_at = int("@" in original)                       # flags come from the ORIGINAL url,
    has_userinfo = int("@" in split_url(original)[4])   # before userinfo is stripped
    raw = canonicalize_url(original)
    scheme, host, path, query, netloc = split_url(raw)
    ip = is_ip_host(host)

    if host and not ip:
        ext = _EXTRACT(host)
        registered = f"{ext.domain}.{ext.suffix}" if ext.suffix and ext.domain else host
        subdomain = ext.subdomain
        tld = ext.suffix.rsplit(".", 1)[-1] if ext.suffix else ""
        reg_label = ext.domain
    else:
        registered, subdomain, tld, reg_label = host, "", "", ""

    sub_labels = [l for l in subdomain.split(".") if l]
    sub_tokens = [t for t in _NON_ALPHA.split(subdomain) if t]
    reg_tokens = [t for t in _NON_ALPHA.split(reg_label) if t]

    host_digits = sum(c.isdigit() for c in host)
    lower = raw.lower()
    has_port = 0
    try:
        has_port = 1 if urlsplit(raw if _SCHEME_RE.match(raw) else "http://" + raw).port else 0
    except ValueError:
        pass

    feats = {
        "url_length": len(raw),
        "host_length": len(host),
        "path_length": len(path),
        "query_length": len(query),
        "path_depth": len([s for s in path.split("/") if s]),
        "num_dots": raw.count("."),
        "host_hyphens": host.count("-"),
        "host_digits": host_digits,
        "host_digit_ratio": host_digits / len(host) if host else 0.0,
        "special_chars": sum(c in _SPECIAL_CHARS for c in raw),
        "subdomain_count": len(sub_labels),
        "is_ip_host": int(ip),
        "has_at_symbol": has_at,
        "has_userinfo": has_userinfo,
        "has_port": has_port,
        "has_punycode": int("xn--" in host),
        "is_https": int(scheme == "https"),
        "tld_risk": int(tld in RISKY_TLDS),
        "suspicious_keyword_count": sum(k in lower for k in SUSPICIOUS_KEYWORDS),
        # brand shows up in a SUBDOMAIN but the registered domain is not the brand's own
        "brand_in_subdomain_mismatch": _brand_mismatch(sub_tokens, registered),
        # brand shows up in the registered name (paypal-secure.com) but is not the brand's domain
        "brand_in_registered_mismatch": _brand_mismatch(reg_tokens, registered),
        "host_entropy": round(_entropy(host), 4),
    }
    assert list(feats) == FEATURE_NAMES
    return feats


def features_to_vector(feats):
    """Order-safe conversion for serving."""
    return [feats[name] for name in FEATURE_NAMES]
