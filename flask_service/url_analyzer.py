"""
url_analyzer.py
---------------
Static, offline URL feature extraction and phishing-indicator analysis.

SECURITY GUARANTEE: This module NEVER visits, resolves DNS, opens sockets,
or executes any submitted URL. All checks run strictly on string syntax in memory.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Any
from urllib.parse import urlparse

URL_EXTRACT_RE = re.compile(
    r"\b(?:https?://|www\.)[^\s<>\"')\]}]+|"
    r"\b[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
    r"(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*\."
    r"(?:com|net|org|edu|gov|io|co|uk|de|xyz|top|tk|ml|ga|cf|gq|click|info|"
    r"biz|zip|mov|shop|online|site|link|support|secure|verify|live|cc|ru|cn)"
    r"(?:/[^\s<>\"')\]}]*)?",
    re.IGNORECASE,
)

SUSPICIOUS_TLDS = {
    "xyz", "top", "tk", "ml", "ga", "cf", "gq", "click", "zip", "mov",
    "shop", "online", "site", "link", "info", "biz", "cc", "ru", "cn",
}

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "rb.gy", "is.gd", "cutt.ly",
    "goo.gl", "shorturl.at", "ow.ly", "tiny.cc",
}

BRAND_KEYWORDS = (
    "paypal", "apple", "microsoft", "google", "amazon", "netflix", "dhl",
    "fedex", "ups", "usps", "chase", "hsbc", "barclays", "binance",
    "coinbase", "whatsapp", "instagram", "facebook", "bank",
)

PATH_LURE_RE = re.compile(
    r"(login|signin|verify|account|update[-_]?billing|reset[-_]?pass|"
    r"wallet|secure|confirm|unlock|webmail|otp)",
    re.IGNORECASE,
)


def defang_url(raw_url: str) -> str:
    """Replace executable schemes and dots so URLs cannot be clicked accidentally."""
    defanged = re.sub(r"^https://", "hxxps://", raw_url, flags=re.IGNORECASE)
    defanged = re.sub(r"^http://", "hxxp://", defanged, flags=re.IGNORECASE)
    defanged = re.sub(r"^ftp://", "fxp://", defanged, flags=re.IGNORECASE)
    return defanged.replace(".", "[.]")


def defang_text(text: str) -> str:
    """Defang all URL-like substrings found within a message body."""
    return URL_EXTRACT_RE.sub(lambda m: defang_url(m.group(0)), text)


def extract_urls(text: str, limit: int = 5) -> list[str]:
    """Extract unique URL-like tokens from text without contacting them."""
    seen: set[str] = set()
    urls: list[str] = []
    for match in URL_EXTRACT_RE.finditer(text):
        cleaned = match.group(0).rstrip(".,;:!?)")
        if len(cleaned) < 4:
            continue
        if "@" in cleaned.split("/", 1)[0]:
            continue
        if cleaned not in seen:
            seen.add(cleaned)
            urls.append(cleaned)
        if len(urls) >= limit:
            break
    return urls


def _is_ip_literal(hostname: str) -> bool:
    try:
        ipaddress.ip_address(hostname.strip("[]"))
        return True
    except ValueError:
        return False


def validate_url_syntax(raw_url: str) -> tuple[bool, str | None, str]:
    """Validate URL format purely in memory. Returns (valid, error_message, normalized)."""
    trimmed = raw_url.strip()
    if not trimmed:
        return False, "URL cannot be empty.", ""
    if any(ch.isspace() for ch in trimmed):
        return False, "URL cannot contain whitespace characters.", trimmed

    has_scheme = bool(re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", trimmed))
    candidate = trimmed if has_scheme else f"http://{trimmed}"

    parsed = urlparse(candidate)
    if parsed.scheme.lower() not in {"http", "https", "ftp"}:
        return (
            False,
            f"Unsupported URL scheme '{parsed.scheme}'. Only http, https, and ftp are analyzed.",
            trimmed,
        )

    host = parsed.hostname or ""
    if not host or ("." not in host and not _is_ip_literal(host)):
        return False, "Provide a valid domain name or IP address.", trimmed

    return True, None, candidate


def analyze_url(raw_url: str, id_prefix: str = "url-0") -> dict[str, Any]:
    """
    Extract offline structural features and suspicious URL indicators.
    Never performs DNS lookups or HTTP requests to the submitted URL.
    """
    valid, error_message, normalized = validate_url_syntax(raw_url)
    defanged = defang_url(raw_url.strip())

    if not valid:
        return {
            "valid": False,
            "error": error_message,
            "defanged_url": defanged,
            "features": {},
            "indicators": [],
            "threat_tags": [],
            "rule_score": 0,
            "rule_assessment": "Invalid URL",
        }

    parsed = urlparse(normalized)
    host = (parsed.hostname or "").lower()
    host_parts = [part for part in host.split(".") if part]
    tld = host_parts[-1] if host_parts else ""
    is_ip = _is_ip_literal(host)
    subdomain_count = 0 if is_ip else max(0, len(host_parts) - 2)
    hyphen_count = host.count("-")
    has_at_symbol = "@" in raw_url
    has_punycode = "xn--" in host
    path_and_query = f"{parsed.path}{'?' + parsed.query if parsed.query else ''}"
    port = parsed.port

    indicators: list[dict[str, Any]] = []
    threat_tags: list[str] = []
    score = 0

    def _add(
        ind_id: str,
        name: str,
        category: str,
        severity: str,
        weight: int,
        matched: str,
        explanation: str,
    ) -> None:
        nonlocal score
        indicators.append(
            {
                "id": f"{id_prefix}-{ind_id}",
                "ruleName": name,
                "category": category,
                "severity": severity,
                "weight": weight,
                "matchedText": matched,
                "explanation": explanation,
            }
        )
        score += weight
        if category not in threat_tags:
            threat_tags.append(category)

    if parsed.scheme.lower() == "http":
        _add(
            "http",
            "Unencrypted HTTP scheme",
            "malicious_url",
            "low",
            10,
            defanged,
            "Uses plain HTTP instead of TLS-encrypted HTTPS. Legitimate login and banking pages enforce HTTPS.",
        )

    if is_ip:
        _add(
            "ip-host",
            "Raw IP address used as hostname",
            "malicious_url",
            "high",
            30,
            defang_url(host),
            "Legitimate public websites rarely direct users to a raw IP address instead of a registered domain.",
        )

    if has_at_symbol:
        _add(
            "at-symbol",
            'Embedded "@" authority character',
            "malicious_url",
            "high",
            32,
            defanged,
            'An "@" in a URL can disguise the real target domain behind misleading leading text.',
        )

    if has_punycode:
        _add(
            "punycode",
            "Punycode (IDN) hostname detected",
            "phishing",
            "high",
            30,
            defang_url(host),
            "Internationalized punycode domains (xn--) can visually impersonate trusted Latin brand names.",
        )

    if tld in SUSPICIOUS_TLDS:
        _add(
            "tld",
            f"High-abuse top-level domain (.{tld})",
            "malicious_url",
            "medium",
            18,
            f"[.]{tld}",
            f"Domains ending in .{tld} are disproportionately used for short-lived phishing campaigns.",
        )

    if any(host == short or host.endswith(f".{short}") for short in URL_SHORTENERS):
        _add(
            "shortener",
            "URL shortener obscures destination",
            "malicious_url",
            "medium",
            18,
            defang_url(host),
            "Shortened links mask the true destination host until clicked.",
        )

    if subdomain_count >= 2:
        _add(
            "subdomains",
            "Deeply nested subdomains",
            "phishing",
            "medium",
            18,
            defang_url(host),
            "Attackers place trusted names in left-hand subdomains to distract from the registered root domain on the right.",
        )

    root_domain = ".".join(host_parts[-2:]) if len(host_parts) >= 2 else host
    for brand in BRAND_KEYWORDS:
        if brand in host:
            official_roots = {
                f"{brand}.com",
                f"{brand}.org",
                f"{brand}.net",
                f"{brand}.co.uk",
            }
            if root_domain not in official_roots:
                _add(
                    "brand-lookalike",
                    f"Potential brand lookalike ({brand})",
                    "phishing",
                    "high",
                    28,
                    defang_url(host),
                    f'Hostname references "{brand}" outside its expected primary domain pattern.',
                )
                break

    if PATH_LURE_RE.search(path_and_query):
        _add(
            "path-lure",
            "Credential or verification path keywords",
            "credential_theft",
            "medium",
            14,
            defang_url(path_and_query[:80]),
            "The path contains sign-in, verification, or billing terms common in credential-harvesting links.",
        )

    if hyphen_count >= 2 or len(raw_url.strip()) > 95:
        _add(
            "complexity",
            "Multiple hyphens in hostname" if hyphen_count >= 2 else "Unusually long URL string",
            "malicious_url",
            "low",
            10,
            defanged[:64] + ("…" if len(defanged) > 64 else ""),
            "Excessive hyphens or long query strings often obscure malicious destinations.",
        )

    if port is not None and port not in {80, 443, 21}:
        _add(
            "nonstandard-port",
            f"Non-standard port ({port})",
            "malicious_url",
            "medium",
            16,
            f":{port}",
            "Public login pages rarely operate on unusual custom port numbers.",
        )

    rule_score = min(100, score)
    if rule_score >= 45:
        assessment = "Potential Scam"
    elif rule_score >= 20:
        assessment = "Suspicious"
    else:
        assessment = "Likely Legitimate"

    features = {
        "scheme": parsed.scheme.lower(),
        "url_length": len(raw_url.strip()),
        "host_length": len(host),
        "path_length": len(parsed.path),
        "query_length": len(parsed.query),
        "dot_count": host.count("."),
        "hyphen_count": hyphen_count,
        "subdomain_count": subdomain_count,
        "digit_count_in_host": sum(ch.isdigit() for ch in host),
        "has_ip_address": is_ip,
        "has_at_symbol": has_at_symbol,
        "has_punycode": has_punycode,
        "uses_https": parsed.scheme.lower() == "https",
        "tld": tld,
        "has_nonstandard_port": port is not None and port not in {80, 443, 21},
    }

    return {
        "valid": True,
        "error": None,
        "defanged_url": defanged,
        "features": features,
        "indicators": indicators,
        "threat_tags": threat_tags,
        "rule_score": rule_score,
        "rule_assessment": assessment,
        "visited_website": False,
    }
