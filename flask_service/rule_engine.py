"""
rule_engine.py
--------------
Deterministic suspicious-phrase, social-engineering pattern, and sensitive-data
redaction engine for SMS, WhatsApp, and Email inputs.

These rules produce explainable static indicators ONLY. They are NOT a trained
machine learning classifier and do NOT produce calibrated ML confidence scores.
"""

from __future__ import annotations

import re
from typing import Any

RuleSpec = dict[str, Any]

MESSAGE_RULES: list[RuleSpec] = [
    {
        "id": "rule-urgency-deadline",
        "ruleName": "Urgency and countdown pressure",
        "pattern": re.compile(
            r"\b(urgent|immediately|right now|within\s+\d+\s*(?:hours?|hrs?|minutes?|mins?)|"
            r"final\s+notice|expires?\s+today|act\s+now|last\s+chance|before\s+they\s+close)\b",
            re.IGNORECASE,
        ),
        "category": "phishing",
        "severity": "medium",
        "weight": 18,
        "explanation": (
            "Artificial time pressure discourages recipients from verifying the sender "
            "through an independent official channel."
        ),
    },
    {
        "id": "rule-account-threat",
        "ruleName": "Account suspension or lockout warning",
        "pattern": re.compile(
            r"\b(account\s+(?:has\s+been\s+)?(?:suspended|locked|disabled|blocked|restricted|closed)|"
            r"unusual\s+activity|unauthorized\s+(?:access|login|transaction)|"
            r"permanent(?:ly)?\s+blocked|card\s+will\s+be\s+blocked)\b",
            re.IGNORECASE,
        ),
        "category": "phishing",
        "severity": "high",
        "weight": 22,
        "explanation": (
            "Fear-based warnings about frozen bank accounts or fraud alerts are classic "
            "social engineering lures."
        ),
    },
    {
        "id": "rule-credential-request",
        "ruleName": "OTP, PIN, or credential solicitation",
        "pattern": re.compile(
            r"\b(reply\s+with\s+(?:your\s+)?(?:otp|code|pin|password)|"
            r"share\s+(?:your\s+)?(?:otp|verification\s+code|pin|password)|"
            r"confirm\s+your\s+password|enter\s+your\s+(?:card|cvv|pin|password)|"
            r"verify\s+your\s+identity)\b",
            re.IGNORECASE,
        ),
        "category": "credential_theft",
        "severity": "high",
        "weight": 28,
        "explanation": (
            "Direct requests to send or re-enter passwords, PINs, or one-time codes "
            "strongly suggest credential harvesting."
        ),
    },
    {
        "id": "rule-financial-lure",
        "ruleName": "High-risk payment method or fee demand",
        "pattern": re.compile(
            r"\b(gift\s*cards?|crypto(?:currency)?\s*(?:wallet|transfer)?|bitcoin|usdt|"
            r"wire\s+transfer|transfer(?:red)?\s+\$?\d+|release\s+fee|customs\s+fee|"
            r"processing\s+fee|urgent(?:ly)?\s+need\s+\$?\d+)\b",
            re.IGNORECASE,
        ),
        "category": "financial_fraud",
        "severity": "high",
        "weight": 26,
        "explanation": (
            "Requests involving irreversible payment rails such as gift cards, wire "
            "transfers, or cryptocurrency are frequent fraud indicators."
        ),
    },
    {
        "id": "rule-impersonation",
        "ruleName": "New-number impersonation cue",
        "pattern": re.compile(
            r"\b(new\s+number|dropped\s+my\s+phone|lost\s+my\s+phone|"
            r"friend'?s\s+(?:new\s+)?number|do\s+not\s+call\s+this\s+number|"
            r"can'?t\s+talk\s+right\s+now|hi\s+mom|hi\s+dad)\b",
            re.IGNORECASE,
        ),
        "category": "whatsapp_impersonation",
        "severity": "high",
        "weight": 28,
        "explanation": (
            "Scammers commonly pose as a relative or colleague on an unknown number "
            "and discourage voice calls."
        ),
    },
    {
        "id": "rule-delivery-lure",
        "ruleName": "Courier delivery problem lure",
        "pattern": re.compile(
            r"\b(parcel|package|delivery)\s+(?:could\s+not\s+be\s+delivered|held|pending|"
            r"failed|incomplete\s+address|reschedule\s+delivery)\b",
            re.IGNORECASE,
        ),
        "category": "smishing",
        "severity": "medium",
        "weight": 16,
        "explanation": (
            "Fake courier redelivery notices direct victims to spoofed forms to capture "
            "payment card details via small 'fee' prompts."
        ),
    },
    {
        "id": "rule-prize-refund",
        "ruleName": "Unsolicited prize, lottery, or refund lure",
        "pattern": re.compile(
            r"\b(congratulations|you\s+(?:have\s+)?won|claim\s+your\s+"
            r"(?:prize|reward|bonus|refund)|selected\s+winner|tax\s+refund\s+pending|"
            r"guaranteed\s+returns?|free\s+(?:gift|iphone|voucher))\b",
            re.IGNORECASE,
        ),
        "category": "financial_fraud",
        "severity": "medium",
        "weight": 20,
        "explanation": (
            "Unexpected prizes, refunds, or guaranteed returns entice targets to share "
            "financial or identity details."
        ),
    },
]

EMAIL_EXTRA_RULES: list[RuleSpec] = [
    {
        "id": "rule-email-generic-greeting",
        "ruleName": "Generic impersonal greeting",
        "pattern": re.compile(
            r"\b(dear\s+(?:user|customer|valued\s+member|account\s+holder|client)|hello\s+user)\b",
            re.IGNORECASE,
        ),
        "category": "phishing",
        "severity": "low",
        "weight": 10,
        "explanation": (
            "Mass-distributed phishing templates typically avoid addressing recipients "
            "by their verified name."
        ),
    },
    {
        "id": "rule-email-password-expiry",
        "ruleName": "Password expiration or lockout notice",
        "pattern": re.compile(
            r"\b(password\s+expir(?:es?|ation)|sign\s+in\s+immediately|"
            r"verify\s+your\s+(?:account|mailbox|credentials)|reset\s+your\s+password\s+now|"
            r"avoid\s+(?:immediate\s+)?account\s+lockout)\b",
            re.IGNORECASE,
        ),
        "category": "credential_theft",
        "severity": "high",
        "weight": 24,
        "explanation": (
            "Urgent mailbox expiration warnings commonly direct users to cloned webmail "
            "sign-in forms."
        ),
    },
    {
        "id": "rule-email-attachment",
        "ruleName": "Unexpected attachment or macro prompt",
        "pattern": re.compile(
            r"\b(download\s+the\s+attached|open\s+the\s+attached\s+"
            r"(?:form|invoice|pdf|file|html)|enable\s+macros?|install\s+this\s+apk|"
            r"view\s+encrypted\s+document)\b",
            re.IGNORECASE,
        ),
        "category": "phishing",
        "severity": "medium",
        "weight": 18,
        "explanation": (
            "Solicited macros, HTML attachments, or sideloaded APKs are common malware "
            "delivery techniques."
        ),
    },
    {
        "id": "rule-email-bec-payment",
        "ruleName": "Invoice or bank-detail modification cue",
        "pattern": re.compile(
            r"\b(updated\s+bank\s+details|overdue\s+invoice|remittance\s+advice|"
            r"confidential\s+request|pay\s+outstanding\s+balance)\b",
            re.IGNORECASE,
        ),
        "category": "financial_fraud",
        "severity": "high",
        "weight": 24,
        "explanation": (
            "Business Email Compromise (BEC) scams attempt to redirect legitimate "
            "invoice payments to attacker-controlled accounts."
        ),
    },
]

_PASSWORD_RE = re.compile(
    r"\b(password|passwd|passcode|pwd|pin(?:\s+code)?)\s*[:=]\s*[\"']?([^\s\"',;]{3,})[\"']?",
    re.IGNORECASE,
)
_OTP_RE = re.compile(
    r"\b((?:otp|one[- ]time(?:\s+pass(?:code|word))?|verification\s+code|"
    r"security\s+code|auth(?:entication)?\s+code|2fa\s+code)[^\d\n]{0,28})(\d{4,8})\b",
    re.IGNORECASE,
)
_CARD_RE = re.compile(r"\b(?:\d[ -]*?){13,19}\b")
_SSN_RE = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")


def redact_sensitive_data(text: str) -> tuple[str, int, list[dict[str, Any]]]:
    """Redact potential passwords, OTPs, card-like sequences, and SSN patterns."""
    redacted = text
    findings: list[dict[str, Any]] = []
    total = 0

    redacted, pwd_count = _PASSWORD_RE.subn(r"\1: [REDACTED_SECRET]", redacted)
    if pwd_count:
        findings.append({"type": "Password Pattern", "count": pwd_count})
        total += pwd_count

    redacted, otp_count = _OTP_RE.subn(r"\1[REDACTED_OTP]", redacted)
    if otp_count:
        findings.append({"type": "OTP / Verification Code", "count": otp_count})
        total += otp_count

    card_count = 0

    def _mask_card(match: re.Match[str]) -> str:
        nonlocal card_count
        digits = re.sub(r"\D", "", match.group(0))
        if 13 <= len(digits) <= 19:
            card_count += 1
            return "[REDACTED_CARD_NUMBER]"
        return match.group(0)

    redacted = _CARD_RE.sub(_mask_card, redacted)
    if card_count:
        findings.append({"type": "Card-like Number", "count": card_count})
        total += card_count

    redacted, ssn_count = _SSN_RE.subn("[REDACTED_ID]", redacted)
    if ssn_count:
        findings.append({"type": "ID / SSN Pattern", "count": ssn_count})
        total += ssn_count

    return redacted, total, findings


def analyze_text_rules(text: str, channel: str = "SMS") -> dict[str, Any]:
    """
    Evaluate deterministic suspicious-phrase rules against sanitized text.

    Returns matched indicators, cumulative rule score (0–100, NOT an ML probability),
    and normalized threat tags.
    """
    normalized_channel = channel.strip()
    rules = list(MESSAGE_RULES)
    if normalized_channel.lower() == "email":
        rules.extend(EMAIL_EXTRA_RULES)

    indicators: list[dict[str, Any]] = []
    threat_tags: list[str] = []
    total_weight = 0

    for rule in rules:
        match = rule["pattern"].search(text)
        if not match:
            continue

        category = rule["category"]
        if normalized_channel.lower() == "sms" and category == "phishing":
            category = "smishing"

        indicators.append(
            {
                "id": rule["id"],
                "ruleName": rule["ruleName"],
                "category": category,
                "severity": rule["severity"],
                "weight": rule["weight"],
                "matchedText": match.group(0),
                "explanation": rule["explanation"],
            }
        )
        total_weight += int(rule["weight"])
        if category not in threat_tags:
            threat_tags.append(category)
        if normalized_channel.lower() == "whatsapp" and rule["id"] == "rule-impersonation":
            if "whatsapp_impersonation" not in threat_tags:
                threat_tags.append("whatsapp_impersonation")

    indicators.sort(key=lambda item: item["weight"], reverse=True)
    rule_score = min(100, total_weight)

    if rule_score >= 45:
        rule_assessment = "Potential Scam"
    elif rule_score >= 20:
        rule_assessment = "Suspicious"
    else:
        rule_assessment = "Likely Legitimate"

    return {
        "indicators": indicators,
        "threat_tags": threat_tags,
        "rule_score": rule_score,
        "rule_assessment": rule_assessment,
        "indicator_count": len(indicators),
    }
