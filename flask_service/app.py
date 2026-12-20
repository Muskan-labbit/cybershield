"""
app.py
------
CyberShield Python Flask Cybersecurity Analysis Microservice.

Routes:
- GET  /health
- POST /analyze/message
- POST /analyze/email
- POST /analyze/url
- POST /analyze/risk
- POST /detect (compatibility router for the Node.js Express backend)
"""

from __future__ import annotations

import hmac
import os
from datetime import datetime, timezone
from typing import Any

from dotenv import load_dotenv
from flask import Flask, jsonify, request
from flask_cors import CORS

from dread import calculate_dread_risk
from ml_model import ScamClassifierService
from recommendations import build_recommendations
from rule_engine import analyze_text_rules, redact_sensitive_data
from stride import map_stride_categories
from url_analyzer import analyze_url, defang_text, defang_url, extract_urls, validate_url_syntax

load_dotenv()

SERVICE_VERSION = "1.0.0"
MAX_TEXT_LENGTH = 4000
MAX_URL_LENGTH = 2048
MIN_TEXT_LENGTH = 5


def create_app() -> Flask:
    app = Flask(__name__)
    app.config["MAX_CONTENT_LENGTH"] = int(os.environ.get("MAX_CONTENT_LENGTH", 64 * 1024))

    allowed_origins_raw = os.environ.get("CORS_ORIGINS", "http://localhost:3000,http://127.0.0.1:3000")
    allowed_origins = [origin.strip() for origin in allowed_origins_raw.split(",") if origin.strip()]
    CORS(app, resources={r"/*": {"origins": allowed_origins}})

    api_key = os.environ.get("FLASK_API_KEY", "").strip() or None
    classifier = ScamClassifierService()

    def _check_api_key() -> tuple[bool, Any]:
        if not api_key:
            return True, None
        provided = request.headers.get("X-API-Key", "")
        if not provided or not hmac.compare_digest(provided, api_key):
            return False, (
                jsonify({"error": "unauthorized", "message": "Invalid or missing X-API-Key header."}),
                401,
            )
        return True, None

    def _get_json_body() -> tuple[dict[str, Any] | None, Any]:
        if not request.is_json:
            return None, (
                jsonify({"error": "invalid_content_type", "message": "Request body must be JSON."}),
                415,
            )
        data = request.get_json(silent=True)
        if not isinstance(data, dict):
            return None, (
                jsonify({"error": "invalid_json", "message": "Malformed JSON request body."}),
                400,
            )
        return data, None

    def _extract_text_field(data: dict[str, Any], field_names: tuple[str, ...]) -> str:
        for name in field_names:
            val = data.get(name)
            if isinstance(val, str):
                return val.strip()
        return ""

    def _merge_outcome(rule_result: dict[str, Any], ml_result: dict[str, Any]) -> tuple[str, bool, str]:
        """
        Keep ML classification distinct from rule indicators.
        If the ML model is NOT trained, return the transparent preliminary rule assessment
        with `is_preliminary = True`.
        """
        if ml_result["available"]:
            outcome = str(ml_result["outcome"])
            summary = (
                f"Classified as '{outcome}' by the trained {ml_result['model_name']} model "
                f"(confidence: {ml_result['confidence']}%). Rule engine matched "
                f"{rule_result['indicator_count']} supporting indicator(s)."
            )
            return outcome, False, summary

        outcome = str(rule_result["rule_assessment"])
        summary = (
            f"Preliminary rule-based assessment: '{outcome}' based on "
            f"{rule_result['indicator_count']} matched indicator(s) "
            f"(rule score: {rule_result['rule_score']}/100). "
            "No ML model confidence is available until train.py is run on a real dataset."
        )
        return outcome, True, summary

    @app.after_request
    def _security_headers(response: Any) -> Any:
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        return response

    @app.errorhandler(413)
    def _handle_too_large(_err: Any) -> Any:
        return jsonify({"error": "payload_too_large", "message": "Request body exceeds allowed size limit."}), 413

    @app.errorhandler(404)
    def _handle_not_found(_err: Any) -> Any:
        return jsonify({"error": "not_found", "message": "Endpoint not found."}), 404

    @app.errorhandler(500)
    def _handle_internal(_err: Any) -> Any:
        return jsonify({"error": "internal_error", "message": "An unexpected server error occurred."}), 500

    @app.get("/health")
    def health() -> Any:
        ml_status = classifier.status_summary()
        return jsonify(
            {
                "status": "ok",
                "service": "cybershield-flask-service",
                "version": SERVICE_VERSION,
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "model_trained": ml_status["model_trained"],
                "model_name": ml_status["model_name"],
                "ml_model": ml_status,
            }
        )

    def _run_message_pipeline(raw_text: str, channel: str) -> Any:
        if len(raw_text) < MIN_TEXT_LENGTH:
            return jsonify({"error": "validation_error", "message": f"Message text must be at least {MIN_TEXT_LENGTH} characters."}), 400
        if len(raw_text) > MAX_TEXT_LENGTH:
            return jsonify({"error": "payload_too_large", "message": f"Message text exceeds {MAX_TEXT_LENGTH} characters."}), 413

        sanitized, redacted_count, redaction_findings = redact_sensitive_data(raw_text)
        embedded_urls = extract_urls(sanitized)
        embedded_urls_defanged = [defang_url(u) for u in embedded_urls]

        rule_result = analyze_text_rules(sanitized, channel=channel)
        indicators = list(rule_result["indicators"])
        threat_tags = list(rule_result["threat_tags"])

        url_analyses = []
        for idx, url_token in enumerate(embedded_urls):
            res = analyze_url(url_token, id_prefix=f"msg-url-{idx}")
            url_analyses.append(
                {
                    "defanged_url": res["defanged_url"],
                    "features": res["features"],
                    "indicators": res["indicators"],
                    "visited_website": False,
                }
            )
            indicators.extend(res["indicators"])
            for tag in res["threat_tags"]:
                if tag not in threat_tags:
                    threat_tags.append(tag)

        ml_result = classifier.predict(sanitized)
        stride_result = map_stride_categories(indicators=indicators, threat_tags=threat_tags)
        recommendations = build_recommendations(
            threat_tags=threat_tags,
            stride_ids=stride_result["stride_ids"],
        )

        outcome, is_preliminary, summary = _merge_outcome(rule_result, ml_result)

        return jsonify(
            {
                "channel": channel,
                "outcome": outcome,
                "is_preliminary": is_preliminary,
                "model_trained": classifier.is_trained,
                "model_name": ml_result["model_name"],
                "ml_model": ml_result,
                "confidence": ml_result["confidence"],
                "rule_engine": {
                    "rule_score": rule_result["rule_score"],
                    "rule_assessment": rule_result["rule_assessment"],
                    "indicator_count": len(indicators),
                },
                "summaryExplanation": summary,
                "defanged_preview": defang_text(sanitized),
                "extracted_urls_defanged": embedded_urls_defanged,
                "url_analyses": url_analyses,
                "redacted_fields_count": redacted_count,
                "redaction_findings": redaction_findings,
                "indicators": indicators,
                "suggestedStride": stride_result["stride_ids"],
                "stride": stride_result["categories"],
                "threatTags": threat_tags or ["general_hygiene"],
                "recommendations": recommendations,
                "severity_distinction": (
                    "ML model confidence estimates whether content is fraudulent. "
                    "Use POST /analyze/risk separately to compute DREAD impact severity (1–5)."
                ),
            }
        )

    @app.post("/analyze/message")
    def analyze_message() -> Any:
        ok, err_resp = _check_api_key()
        if not ok:
            return err_resp
        data, json_err = _get_json_body()
        if json_err:
            return json_err

        raw_text = _extract_text_field(data, ("text", "input_text", "message"))
        channel_raw = str(data.get("channel") or data.get("input_type") or "SMS").strip()
        channel = "WhatsApp" if channel_raw.lower() == "whatsapp" else "SMS"
        return _run_message_pipeline(raw_text, channel)

    @app.post("/analyze/email")
    def analyze_email() -> Any:
        ok, err_resp = _check_api_key()
        if not ok:
            return err_resp
        data, json_err = _get_json_body()
        if json_err:
            return json_err

        subject = str(data.get("subject") or "").strip()
        body = _extract_text_field(data, ("body", "text", "input_text"))
        combined = f"Subject: {subject}\n{body}".strip() if subject else body
        return _run_message_pipeline(combined, "Email")

    @app.post("/analyze/url")
    def analyze_url_route() -> Any:
        ok, err_resp = _check_api_key()
        if not ok:
            return err_resp
        data, json_err = _get_json_body()
        if json_err:
            return json_err

        raw_url = _extract_text_field(data, ("url", "input_text"))
        if not raw_url:
            return jsonify({"error": "validation_error", "message": "URL input cannot be empty."}), 400
        if len(raw_url) > MAX_URL_LENGTH:
            return jsonify({"error": "payload_too_large", "message": f"URL exceeds {MAX_URL_LENGTH} characters."}), 413

        valid, syntax_err, _ = validate_url_syntax(raw_url)
        if not valid:
            return jsonify({"error": "invalid_url", "message": syntax_err}), 400

        url_result = analyze_url(raw_url, id_prefix="url-0")
        indicators = url_result["indicators"]
        threat_tags = url_result["threat_tags"] or ["malicious_url"]
        stride_result = map_stride_categories(indicators=indicators, threat_tags=threat_tags)
        recommendations = build_recommendations(
            threat_tags=threat_tags,
            stride_ids=stride_result["stride_ids"],
        )

        # Text ML model is trained on message corpora, not raw URLs; be explicit.
        ml_info = {
            "available": False,
            "status": "not_applicable_for_url" if classifier.is_trained else "untrained",
            "model_name": None,
            "prediction": None,
            "confidence": None,
            "message": (
                "URL analysis uses offline static feature extraction without visiting the site. "
                "The TF-IDF + Logistic Regression model applies to message/email text."
            ),
        }

        summary = (
            f"Offline URL inspection flagged {len(indicators)} structural indicator(s) "
            f"(rule score: {url_result['rule_score']}/100, assessment: {url_result['rule_assessment']}). "
            "The submitted URL was never visited or resolved."
        )

        return jsonify(
            {
                "channel": "URL",
                "outcome": url_result["rule_assessment"],
                "is_preliminary": True,
                "model_trained": classifier.is_trained,
                "model_name": None,
                "ml_model": ml_info,
                "confidence": None,
                "visited_website": False,
                "defanged_url": url_result["defanged_url"],
                "extracted_urls_defanged": [url_result["defanged_url"]],
                "features": url_result["features"],
                "rule_engine": {
                    "rule_score": url_result["rule_score"],
                    "rule_assessment": url_result["rule_assessment"],
                    "indicator_count": len(indicators),
                },
                "summaryExplanation": summary,
                "indicators": indicators,
                "suggestedStride": stride_result["stride_ids"],
                "stride": stride_result["categories"],
                "threatTags": threat_tags,
                "recommendations": recommendations,
                "severity_distinction": (
                    "URL indicator score reflects static syntax features only. "
                    "Use POST /analyze/risk separately to score DREAD impact severity (1–5)."
                ),
            }
        )

    @app.post("/analyze/risk")
    def analyze_risk() -> Any:
        ok, err_resp = _check_api_key()
        if not ok:
            return err_resp
        data, json_err = _get_json_body()
        if json_err:
            return json_err

        raw_dread = data.get("dread") if isinstance(data.get("dread"), dict) else data
        try:
            dread_result = calculate_dread_risk(raw_dread)
        except ValueError as exc:
            return jsonify({"error": "validation_error", "message": str(exc)}), 400

        raw_tags = data.get("threat_tags") if isinstance(data.get("threat_tags"), list) else []
        raw_indicators = data.get("indicators") if isinstance(data.get("indicators"), list) else []
        stride_result = map_stride_categories(
            indicators=raw_indicators,
            threat_tags=[str(t) for t in raw_tags],
        )
        recommendations = build_recommendations(
            threat_tags=[str(t) for t in raw_tags],
            stride_ids=stride_result["stride_ids"],
        )

        # Keep optional ML confidence strictly separate from DREAD risk output
        raw_ml_conf = data.get("model_confidence")
        model_confidence = (
            float(raw_ml_conf)
            if isinstance(raw_ml_conf, (int, float)) and not isinstance(raw_ml_conf, bool)
            else None
        )

        return jsonify(
            {
                "dread": dread_result,
                "risk_level": dread_result["risk_level"],
                "average_score": dread_result["average_score"],
                "total_score": dread_result["total_score"],
                "stride": stride_result["categories"],
                "stride_ids": stride_result["stride_ids"],
                "recommendations": recommendations,
                "model_confidence": model_confidence,
                "distinction": (
                    "DREAD risk_level measures potential impact severity (1–5). "
                    "model_confidence (when supplied by a trained classifier) measures fraud likelihood."
                ),
            }
        )

    @app.post("/detect")
    def detect_compat() -> Any:
        """Compatibility route allowing POST /detect callers to dispatch by input_type."""
        ok, err_resp = _check_api_key()
        if not ok:
            return err_resp
        data, json_err = _get_json_body()
        if json_err:
            return json_err

        input_type = str(data.get("input_type") or "SMS").strip().lower()
        text = _extract_text_field(data, ("input_text", "text", "url", "body"))
        if input_type == "url":
            with app.test_request_context(
                "/analyze/url",
                method="POST",
                json={"url": text},
                headers={"X-API-Key": api_key} if api_key else {},
            ):
                return analyze_url_route()
        if input_type == "email":
            with app.test_request_context(
                "/analyze/email",
                method="POST",
                json={"body": text},
                headers={"X-API-Key": api_key} if api_key else {},
            ):
                return analyze_email()
        channel = "WhatsApp" if input_type == "whatsapp" else "SMS"
        with app.test_request_context(
            "/analyze/message",
            method="POST",
            json={"text": text, "channel": channel},
            headers={"X-API-Key": api_key} if api_key else {},
        ):
            return analyze_message()

    return app


app = create_app()

if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    debug = os.environ.get("FLASK_DEBUG", "false").lower() == "true"
    app.run(host="127.0.0.1", port=port, debug=debug)
