"""
stride.py
---------
Maps detected threat tags and static indicators to STRIDE threat categories.
"""

from __future__ import annotations

from typing import Any

STRIDE_CATALOG: dict[str, dict[str, str]] = {
    "spoofing": {
        "id": "spoofing",
        "letter": "S",
        "name": "Spoofing",
        "description": "Impersonating a trusted sender, brand, bank, courier, or domain.",
    },
    "tampering": {
        "id": "tampering",
        "letter": "T",
        "name": "Tampering",
        "description": "Unauthorized alteration of links, invoices, attachments, or payment details.",
    },
    "repudiation": {
        "id": "repudiation",
        "letter": "R",
        "name": "Repudiation",
        "description": "Lack of verifiable sender origin or audit trail allowing attackers to deny actions.",
    },
    "information_disclosure": {
        "id": "information_disclosure",
        "letter": "I",
        "name": "Information Disclosure",
        "description": "Unauthorized exposure of passwords, OTPs, payment cards, or personal records.",
    },
    "denial_of_service": {
        "id": "denial_of_service",
        "letter": "D",
        "name": "Denial of Service",
        "description": "Disrupting legitimate account access, service availability, or device usability.",
    },
    "elevation_of_privilege": {
        "id": "elevation_of_privilege",
        "letter": "E",
        "name": "Elevation of Privilege",
        "description": "Obtaining higher account permissions through stolen tokens, macros, or malware.",
    },
}

RULE_TO_STRIDE: dict[str, list[str]] = {
    "rule-urgency-deadline": ["spoofing"],
    "rule-account-threat": ["spoofing", "denial_of_service"],
    "rule-credential-request": ["information_disclosure", "elevation_of_privilege"],
    "rule-financial-lure": ["tampering", "information_disclosure"],
    "rule-impersonation": ["spoofing", "repudiation"],
    "rule-delivery-lure": ["spoofing"],
    "rule-prize-refund": ["spoofing"],
    "rule-email-generic-greeting": ["spoofing"],
    "rule-email-password-expiry": ["spoofing", "information_disclosure"],
    "rule-email-attachment": ["tampering", "elevation_of_privilege"],
    "rule-email-bec-payment": ["spoofing", "tampering"],
}

URL_SUFFIX_TO_STRIDE: dict[str, list[str]] = {
    "http": ["information_disclosure", "tampering"],
    "ip-host": ["spoofing"],
    "at-symbol": ["spoofing", "tampering"],
    "punycode": ["spoofing"],
    "tld": ["spoofing"],
    "shortener": ["repudiation"],
    "subdomains": ["spoofing"],
    "brand-lookalike": ["spoofing"],
    "path-lure": ["information_disclosure"],
    "complexity": ["tampering"],
    "nonstandard-port": ["tampering"],
}

TAG_TO_STRIDE: dict[str, list[str]] = {
    "phishing": ["spoofing"],
    "smishing": ["spoofing", "repudiation"],
    "whatsapp_impersonation": ["spoofing", "repudiation"],
    "credential_theft": ["information_disclosure", "elevation_of_privilege"],
    "financial_fraud": ["tampering", "information_disclosure"],
    "malicious_url": ["spoofing", "tampering"],
}


def map_stride_categories(
    indicators: list[dict[str, Any]] | None = None,
    threat_tags: list[str] | None = None,
) -> dict[str, Any]:
    """Return matched STRIDE category IDs along with detailed definitions and rationales."""
    reasons: dict[str, list[str]] = {}

    def _add(stride_id: str, reason: str) -> None:
        if stride_id not in STRIDE_CATALOG:
            return
        bucket = reasons.setdefault(stride_id, [])
        if reason not in bucket:
            bucket.append(reason)

    for ind in indicators or []:
        ind_id = str(ind.get("id", ""))
        label = str(ind.get("ruleName", "Matched indicator"))

        if ind_id in RULE_TO_STRIDE:
            for sid in RULE_TO_STRIDE[ind_id]:
                _add(sid, label)
            continue

        suffix = ind_id.rsplit("-", 1)[-1]
        if suffix in URL_SUFFIX_TO_STRIDE:
            for sid in URL_SUFFIX_TO_STRIDE[suffix]:
                _add(sid, label)

    for tag in threat_tags or []:
        for sid in TAG_TO_STRIDE.get(tag, []):
            _add(sid, f"Threat tag: {tag}")

    ordered_ids = [sid for sid in STRIDE_CATALOG if sid in reasons]
    details = [
        {
            **STRIDE_CATALOG[sid],
            "reasons": reasons[sid],
        }
        for sid in ordered_ids
    ]

    return {
        "stride_ids": ordered_ids,
        "categories": details,
    }
