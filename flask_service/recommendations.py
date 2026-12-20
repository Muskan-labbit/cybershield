"""
recommendations.py
------------------
Generates prioritized, actionable security precautions based on identified
threat tags and STRIDE categories.
"""

from __future__ import annotations

from typing import Any

RECOMMENDATIONS_CATALOG: list[dict[str, str]] = [
    {
        "id": "rec-verify-sender",
        "title": "Verify through an independent official channel",
        "category": "phishing",
        "priority": "Essential",
        "action": (
            "Do not call phone numbers or follow links inside an unexpected message. "
            "Open the organization's official app or manually enter its verified domain."
        ),
        "rationale": "Attackers spoof sender IDs, display names, and email headers to imply authority.",
    },
    {
        "id": "rec-no-otp",
        "title": "Never share OTPs, PINs, or passwords",
        "category": "credential_theft",
        "priority": "Essential",
        "action": (
            "Never read back or enter one-time verification codes requested via SMS, call, or email. "
            "Legitimate support teams do not ask for your OTP."
        ),
        "rationale": "Real-time phishing kits immediately replay OTPs to hijack accounts or authorize payments.",
    },
    {
        "id": "rec-inspect-domain",
        "title": "Inspect the root domain before opening links",
        "category": "malicious_url",
        "priority": "Essential",
        "action": (
            "Read domains right-to-left before the first single slash. Watch for hyphenated brand "
            "lookalikes, raw IP hosts, punycode (xn--), and unusual TLDs."
        ),
        "rationale": "Subdomains like 'bank-login.example.xyz' belong to 'example.xyz', not the bank.",
    },
    {
        "id": "rec-mfa",
        "title": "Enable phishing-resistant multi-factor authentication",
        "category": "credential_theft",
        "priority": "Essential",
        "action": "Use passkeys or an authenticator app instead of SMS-only verification where supported.",
        "rationale": "Phishing-resistant MFA blocks sign-ins even if a password is stolen.",
    },
    {
        "id": "rec-smishing-report",
        "title": "Report and block suspected smishing senders",
        "category": "smishing",
        "priority": "Recommended",
        "action": (
            "Forward suspicious SMS messages to your carrier's spam reporting code (such as 7726 where "
            "supported), block the sender, and delete the text."
        ),
        "rationale": "Carrier reporting helps disrupt bulk messaging infrastructure used in fraud campaigns.",
    },
    {
        "id": "rec-whatsapp-pin",
        "title": "Enable WhatsApp two-step verification and verify via call",
        "category": "whatsapp_impersonation",
        "priority": "Essential",
        "action": (
            "Turn on Two-Step Verification in WhatsApp Settings and confirm urgent requests from "
            "friends or colleagues using their previously saved contact number."
        ),
        "rationale": "Impersonation scams rely on new unknown numbers or hijacked accounts.",
    },
    {
        "id": "rec-payment-pause",
        "title": "Pause before making any urgent payment",
        "category": "financial_fraud",
        "priority": "Essential",
        "action": (
            "Refuse demands for gift cards, cryptocurrency, or emergency wire transfers. Verify any "
            "changed invoice bank details using a separate trusted contact."
        ),
        "rationale": "Urgent countdowns and irreversible payment rails are core fraud tactics.",
    },
    {
        "id": "rec-defang-links",
        "title": "Defang suspicious URLs when reporting incidents",
        "category": "malicious_url",
        "priority": "Preventive",
        "action": "Replace 'https://' with 'hxxps://' and '.' with '[.]' inside tickets, emails, or reports.",
        "rationale": "Defanging prevents accidental clicks or automatic link previews.",
    },
    {
        "id": "rec-password-manager",
        "title": "Use unique passwords stored in a password manager",
        "category": "general_hygiene",
        "priority": "Preventive",
        "action": "Avoid reusing passwords across banking, email, shopping, and campus portals.",
        "rationale": "Password managers limit breach blast radius and refuse autofill on spoofed domains.",
    },
    {
        "id": "rec-bank-alerts",
        "title": "Enable instant transaction and sign-in alerts",
        "category": "financial_fraud",
        "priority": "Preventive",
        "action": "Turn on push notifications for new logins, password changes, and card charges.",
        "rationale": "Early alerting limits financial damage and speeds up incident containment.",
    },
]

_PRIORITY_ORDER = {"Essential": 0, "Recommended": 1, "Preventive": 2}


def build_recommendations(
    threat_tags: list[str] | None = None,
    stride_ids: list[str] | None = None,
    limit: int = 8,
) -> list[dict[str, str]]:
    """Return prioritized actionable security recommendations relevant to detected threats."""
    active_tags = set(threat_tags or [])
    active_stride = set(stride_ids or [])

    if "spoofing" in active_stride:
        active_tags.add("phishing")
    if "information_disclosure" in active_stride:
        active_tags.add("credential_theft")
    if "tampering" in active_stride:
        active_tags.add("malicious_url")

    matched = [item for item in RECOMMENDATIONS_CATALOG if item["category"] in active_tags]
    if not matched:
        matched = [
            item
            for item in RECOMMENDATIONS_CATALOG
            if item["category"] in {"general_hygiene", "phishing"}
        ]

    matched.sort(key=lambda item: _PRIORITY_ORDER.get(item["priority"], 3))
    return matched[:limit]
