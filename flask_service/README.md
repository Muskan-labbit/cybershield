# CyberShield Python Flask Microservice

Standalone Python analysis microservice for **CyberShield – Intelligent Scam Detection and Cyber Threat Risk Assessment System**.

It performs:
- Explainable suspicious-phrase & social-engineering rule checks (`rule_engine.py`)
- Real TF-IDF + Logistic Regression text classification (`ml_model.py` + `train.py`)
- Offline, static URL feature extraction without ever visiting or resolving submitted websites (`url_analyzer.py`)
- STRIDE threat category mapping (`stride.py`)
- DREAD 1–5 analyst impact scoring (`dread.py`)
- Threat-aware security recommendations (`recommendations.py`)

> **Honest ML status:** No pretrained model or fake metrics are bundled. Until you run `train.py` on a real labeled CSV dataset, `/health` reports `"model_trained": false` and `POST /analyze/message` / `POST /analyze/email` explicitly return `"confidence": null` with `"is_preliminary": true`.

---

## Project Layout

```text
flask_service/
├── app.py               # Flask routes (/health, /analyze/*)
├── rule_engine.py       # Suspicious phrase/pattern rules & sensitive-data redaction
├── ml_model.py          # TF-IDF + Logistic Regression loader, trainer, predictor
├── train.py             # CLI script to train & evaluate on a real CSV dataset
├── url_analyzer.py      # Static offline URL feature extraction & defanging
├── stride.py            # STRIDE threat category mapping
├── dread.py             # DREAD 1–5 risk calculation & Low/Medium/High/Critical tiers
├── recommendations.py   # Actionable security recommendations
├── requirements.txt     # Python dependencies
└── .env.example         # Environment configuration template
```

---

## 1. Install Dependencies

Requires **Python 3.10+**.

```bash
cd flask_service
python3 -m venv .venv
source .venv/bin/activate        # Windows PowerShell: .venv\Scripts\Activate.ps1
pip install --upgrade pip
pip install -r requirements.txt
cp .env.example .env
```

---

## 2. Train the ML Model on a Real Dataset

Prepare a labeled CSV dataset with at least two columns (default names: `label` and `text`). Accepted binary labels include:
- **Scam / spam (`1`)**: `1`, `scam`, `spam`, `phishing`, `fraud`, `malicious`, `smishing`
- **Legitimate (`0`)**: `0`, `ham`, `legitimate`, `legit`, `benign`, `safe`, `normal`

Public datasets suitable for a university Information Security project include the **UCI SMS Spam Collection** or a labeled phishing email corpus. Save your CSV (for example, `data/dataset.csv`) and run:

```bash
python train.py --data data/dataset.csv --label-col label --text-col text
```

This script:
1. Validates columns, drops blank/duplicate rows, and checks both classes are present.
2. Performs a stratified 80/20 train/test split.
3. Fits `TfidfVectorizer(ngram_range=(1, 2))` + `LogisticRegression(class_weight="balanced")`.
4. Computes and prints real metrics: **accuracy, precision, recall, F1-score, ROC-AUC, and confusion matrix**.
5. Saves `models/scam_classifier.joblib` and `models/evaluation_report.json`.

Only after both artifacts exist will `/health` report `"model_trained": true`.

---

## 3. Run the Flask Server

### Local development
```bash
python app.py
```

### Production WSGI server
```bash
gunicorn -w 2 -b 127.0.0.1:5000 app:app
```

---

## 4. Connect to the CyberShield Node.js Backend

In the root CyberShield app's server environment (never in `VITE_*` frontend variables), set:

```bash
FLASK_API_URL=http://127.0.0.1:5000
FLASK_API_KEY=your-optional-shared-secret
```

Set the matching `FLASK_API_KEY` inside `flask_service/.env` if you want `X-API-Key` authentication between Node.js and Flask.

---

## 5. API Endpoints & Examples

### `GET /health`
Returns service status, model training state, and evaluation metrics if trained.
```bash
curl http://127.0.0.1:5000/health
```

### `POST /analyze/message`
Analyzes SMS or WhatsApp text (`channel`: `"SMS"` or `"WhatsApp"`).
```bash
curl -X POST http://127.0.0.1:5000/analyze/message \
  -H "Content-Type: application/json" \
  -d '{"channel":"SMS","text":"URGENT: Your bank account is suspended. Reply with your OTP code."}'
```

### `POST /analyze/email`
Analyzes email subject and body text.
```bash
curl -X POST http://127.0.0.1:5000/analyze/email \
  -H "Content-Type: application/json" \
  -d '{"subject":"Final Notice: Password Expiration","body":"Dear User, sign in immediately at http://campus-reset.xyz/login"}'
```

### `POST /analyze/url`
Performs purely offline URL syntax and feature extraction (never opens or resolves the website).
```bash
curl -X POST http://127.0.0.1:5000/analyze/url \
  -H "Content-Type: application/json" \
  -d '{"url":"http://paypal.com.account-verify.xyz/login"}'
```

### `POST /analyze/risk`
Computes DREAD risk severity from five analyst-supplied integer scores (`1` to `5`), kept strictly separate from ML model confidence.
```bash
curl -X POST http://127.0.0.1:5000/analyze/risk \
  -H "Content-Type: application/json" \
  -d '{"damage":5,"reproducibility":4,"exploitability":5,"affected_users":4,"discoverability":4,"threat_tags":["credential_theft","phishing"]}'
```

---

## Confidence vs. DREAD Risk Severity
- **Model Confidence (`ml_model.confidence`)**: Probability estimate from the trained Logistic Regression classifier indicating whether text belongs to the scam or legitimate class. Unavailable (`null`) until trained.
- **DREAD Risk Severity (`dread.risk_level`)**: Manual 1–5 analyst impact rating (`Low` 1.0–1.9, `Medium` 2.0–2.9, `High` 3.0–3.9, `Critical` 4.0–5.0) quantifying potential harm if the threat succeeds.
