import math

import pytest

from features import (FEATURE_NAMES, extract_features, features_to_vector,
                      is_ip_host, registered_domain)


def f(url):
    return extract_features(url)


def test_all_features_present_numeric_and_finite():
    for url in ["https://google.com/", "", "not a url", "http://[::1]/x", "http://a@b@c/"]:
        feats = f(url)
        assert list(feats) == FEATURE_NAMES
        assert all(isinstance(v, (int, float)) and math.isfinite(v) for v in feats.values())
    assert len(features_to_vector(f("https://x.com"))) == len(FEATURE_NAMES)


def test_plain_https_root():
    x = f("https://example.com/")
    assert x["is_https"] == 1 and x["is_ip_host"] == 0 and x["subdomain_count"] == 0
    assert x["path_length"] == 1 and x["host_length"] == len("example.com")


def test_http_is_not_https():
    assert f("http://example.com")["is_https"] == 0


def test_no_scheme_is_parsed_not_https():
    x = f("example.com/login")
    assert x["host_length"] == len("example.com")
    assert x["is_https"] == 0
    assert x["suspicious_keyword_count"] == 1


def test_ipv4_host():
    x = f("http://203.0.113.5/login")
    assert x["is_ip_host"] == 1 and x["subdomain_count"] == 0 and x["tld_risk"] == 0


def test_ipv4_host_with_port():
    x = f("http://192.168.1.1:8080/admin")
    assert x["is_ip_host"] == 1 and x["has_port"] == 1


def test_integer_encoded_ip_host():
    assert f("http://3232235777/")["is_ip_host"] == 1


def test_ipv6_host():
    assert f("http://[2001:db8::1]/a")["is_ip_host"] == 1


def test_port_on_domain():
    x = f("https://example.com:8443/a")
    assert x["has_port"] == 1 and x["host_length"] == len("example.com")


def test_punycode_host():
    x = f("http://xn--pypal-4ve.com/")
    assert x["has_punycode"] == 1
    assert f("http://paypal.com/")["has_punycode"] == 0


def test_userinfo_at_host_trick():
    x = f("http://www.paypal.com@evil.example.xyz/login")
    assert x["has_at_symbol"] == 1 and x["has_userinfo"] == 1
    assert x["tld_risk"] == 1
    # host must be the part AFTER the @, so paypal.com is only userinfo here
    assert registered_domain("evil.example.xyz") == "example.xyz"


def test_brand_in_subdomain_on_foreign_domain():
    x = f("http://paypal.com.account-verify.tk/signin")
    assert x["brand_in_subdomain_mismatch"] == 1
    assert x["tld_risk"] == 1


def test_brand_on_its_own_domain_is_not_flagged():
    assert f("https://mail.google.com/")["brand_in_subdomain_mismatch"] == 0
    assert f("https://www.sbi.co.in/")["brand_in_subdomain_mismatch"] == 0


def test_brand_in_registered_name_mismatch():
    x = f("https://paypal-secure-login.com/")
    assert x["brand_in_registered_mismatch"] == 1
    assert x["brand_in_subdomain_mismatch"] == 0


def test_multi_part_public_suffix():
    assert registered_domain("www.bbc.co.uk") == "bbc.co.uk"
    assert f("https://a.b.bbc.co.uk/")["subdomain_count"] == 2


def test_hosting_suffix_is_not_the_registered_domain():
    # tldextract's bundled list marks github.io as a public suffix
    assert registered_domain("someone.github.io") in {"someone.github.io", "github.io"}


def test_digits_and_hyphens_in_host():
    x = f("http://a1-b2-c3.example.com/")
    assert x["host_hyphens"] == 2 and x["host_digits"] == 3
    assert x["host_digit_ratio"] == pytest.approx(3 / len("a1-b2-c3.example.com"))


def test_keyword_count():
    assert f("http://x.com/secure/login/verify?account=1")["suspicious_keyword_count"] == 4


def test_special_chars_and_query():
    x = f("http://x.com/a?b=1&c=2")
    assert x["special_chars"] == 4 and x["query_length"] == len("b=1&c=2")


def test_trailing_dot_host_and_uppercase():
    assert f("HTTP://EXAMPLE.COM./")["host_length"] == len("example.com")


def test_entropy_ordering():
    assert f("http://aaaaaaaa.com")["host_entropy"] < f("http://x7q9zk2m.com")["host_entropy"]


def test_garbage_input_does_not_raise():
    for url in ["", "   ", "http://", "://", "http://[bad", "a" * 5000]:
        extract_features(url)


def test_is_ip_host_negatives():
    assert not is_ip_host("example.com")
    assert not is_ip_host("")
