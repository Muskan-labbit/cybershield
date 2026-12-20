"""
dread.py
--------
Computes DREAD risk severity from five analyst-supplied integer factors (1 to 5).

IMPORTANT: DREAD risk severity measures potential security IMPACT if a threat
succeeds. It is completely distinct from ML model classification confidence.
"""

from __future__ import annotations

from typing import Any

REQUIRED_FACTORS = (
    "damage",
    "reproducibility",
    "exploitability",
    "affected_users",
    "discoverability",
)

FACTOR_ALIASES = {
    "affectedUsers": "affected_users",
}


def classify_dread_level(average_score: float) -> str:
    """Map a 1.0–5.0 DREAD average score to Low, Medium, High, or Critical."""
    if average_score >= 4.0:
        return "Critical"
    if average_score >= 3.0:
        return "High"
    if average_score >= 2.0:
        return "Medium"
    return "Low"


def calculate_dread_risk(raw_scores: dict[str, Any]) -> dict[str, Any]:
    """
    Validate all five DREAD factors (integers 1–5) and compute total, average,
    and risk severity classification. Raises ValueError on invalid input.
    """
    if not isinstance(raw_scores, dict):
        raise ValueError("DREAD scores must be provided as a JSON object.")

    normalized: dict[str, int] = {}
    for key, value in raw_scores.items():
        canonical = FACTOR_ALIASES.get(key, key)
        if canonical in REQUIRED_FACTORS:
            if isinstance(value, bool) or not isinstance(value, (int, float)):
                raise ValueError(f"Factor '{canonical}' must be an integer between 1 and 5.")
            if float(value) != int(value):
                raise ValueError(f"Factor '{canonical}' must be a whole integer between 1 and 5.")
            int_val = int(value)
            if int_val < 1 or int_val > 5:
                raise ValueError(f"Factor '{canonical}' must be between 1 and 5 (got {int_val}).")
            normalized[canonical] = int_val

    missing = [f for f in REQUIRED_FACTORS if f not in normalized]
    if missing:
        raise ValueError(f"Missing required DREAD factors: {', '.join(missing)}.")

    total = sum(normalized[f] for f in REQUIRED_FACTORS)
    average = round(total / 5.0, 2)
    risk_level = classify_dread_level(average)

    return {
        "scores": normalized,
        "total_score": total,
        "max_total": 25,
        "average_score": average,
        "risk_level": risk_level,
        "formula": (
            f"({normalized['damage']} + {normalized['reproducibility']} + "
            f"{normalized['exploitability']} + {normalized['affected_users']} + "
            f"{normalized['discoverability']}) / 5 = {total} / 25"
        ),
        "severity_note": (
            "DREAD risk severity measures potential impact if the threat succeeds (1–5 analyst scale). "
            "It is separate from ML scam classification confidence."
        ),
    }
