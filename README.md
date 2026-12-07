# PhishGuard - Phishing Email Detection System

[![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![Flask](https://img.shields.io/badge/Flask-3.0%2B-000000?logo=flask&logoColor=white)](https://flask.palletsprojects.com/)
[![scikit-learn](https://img.shields.io/badge/scikit--learn-1.4%2B-F7931E?logo=scikit-learn&logoColor=white)](https://scikit-learn.org/)
[![Tests](https://img.shields.io/badge/pytest-40%20passing-10B981)](#running-tests)

PhishGuard is a web application and REST API for analyzing emails for phishing indicators. It combines a deterministic finite automaton (DFA) engine for phrase and URL inspection with a TF-IDF and Logistic Regression classifier, along with an optional Small Language Model (SLM) integration hook.

## Table of Contents

- [Project Overview](#project-overview)
- [Key Features](#key-features)
- [System Architecture](#system-architecture)
- [Application Workflow](#application-workflow)
- [Technology Stack](#technology-stack)
- [Project Directory Structure](#project-directory-structure)
- [Installation and Setup](#installation-and-setup)
- [Environment Configuration](#environment-configuration)
- [Running the Application](#running-the-application)
- [API Documentation](#api-documentation)
- [Dataset Format and Runtime Storage](#dataset-format-and-runtime-storage)
- [Screenshots](#screenshots)
- [Usage](#usage)
- [Security Considerations](#security-considerations)
- [Planned Improvements](#planned-improvements)
- [Contributing](#contributing)
- [License](#license)
- [Author](#author)

## Project Overview

Rule-based filters catch known phishing lures reliably but struggle with reworded text, while statistical classifiers capture vocabulary patterns but can assign low scores to short messages that contain obvious red flags. PhishGuard runs both approaches independently on every request and merges their outputs into a 0 to 100 risk score with supporting reasons:

- **DFA Engine (`dfa_detector.py`)**: Scans tokenized text in a single $O(N)$ pass for known phishing phrases and inspects extracted URLs character by character for structural anomalies.
- **ML Pipeline (`model_detector.py`, `train_model.py`)**: Classifies email text using a `scikit-learn` `TfidfVectorizer` and `LogisticRegression` pipeline and reports the highest-weighted n-grams behind each prediction.
- **Combined Scoring (`combined_detector.py`)**: Weights the ML probability, DFA phrase score, and URL penalty, enforces a minimum risk score of 75.0 when critical indicators appear, and falls back to DFA-only mode if the model file is unavailable.
- **SLM Interface (`slm_detector.py`)**: Defines configuration options and an isolated prompt format (`<UNTRUSTED_EMAIL_CONTENT>`) for connecting a local language model.

## Key Features

### Implemented

- **Token Phrase DFA (`PhraseDFA`)**: Compiles 25 phishing phrases across 80 prefix states using Aho-Corasick failure links. Covered categories include *Credential Harvesting*, *Financial Fraud*, *Urgency & Pressure*, *Account Threat*, *Delivery Lure*, and *Reward Lure*, weighted by `CRITICAL`, `HIGH`, `MEDIUM`, and `LOW` severity.
- **URL Structural DFA (`URLStructureDFA`)**: Parses candidate URLs and flags raw IPv4 hostnames (`IP_ADDRESS_HOST`), `@` userinfo spoofing (`USERINFO_SPOOFING`), percent/hex encoding (`HEX_OBFUSCATION`), non-standard ports (`UNUSUAL_PORT`, outside 80, 443, and 8080), five or more domain labels (`EXCESSIVE_SUBDOMAINS`), and suspicious TLDs (`.xyz`, `.top`, `.tk`, `.ml`, `.ga`, `.cf`, `.gq`, `.work`, `.click`, `.rest`, `.buzz`, `.loan`, `.fit`, `.icu`).
- **ML Probability and Feature Attribution (`ModelDetector`)**: Predicts class probabilities (`0` = Legitimate, `1` = Phishing) and ranks the top contributing terms using $\text{TF-IDF}(w) \times \beta_w$.
- **Disagreement Handling and Safety Floor**: Flags cases where the DFA and ML classifier disagree and raises the combined risk score to at least 75.0 whenever a `CRITICAL` phrase or URL indicator is matched.
- **Reduced Capability Fallback**: When `models/phishing_model.joblib` is missing or fails to load, the service switches to `REDUCED_CAPABILITY_DFA_ONLY` and marks emails with zero DFA matches as `INCONCLUSIVE` (`Analysis Unavailable`) instead of safe.
- **Web Dashboard**: Flask frontend displaying backend and model health, four preset test emails, a risk verdict banner, component breakdown cards, matched phrases, flagged URLs, salient model terms, and a decision log.
- **Training CLI (`train_model.py`)**: Trains and evaluates a classifier from a CSV file with whitespace normalization, deduplication, stratified train/test splitting, and `joblib` export.

### Planned / Stubbed

- **External SLM Inference (`SLMDetector`)**: Configuration flags and prompt construction are implemented, but `SLMDetector.analyze()` does not yet send live HTTP requests to an external inference server. By default, SLM integration is disabled (`UNAVAILABLE_OR_DISABLED`).

## System Architecture

```mermaid
graph TD
    Client["Web Dashboard / HTTP Client"] -->|"GET / POST JSON"| Flask["Flask Server (app.py)"]

    subgraph Validation ["Request Validation"]
        Flask -->|"Type & Length Checks"| Combined["CombinedDetector (combined_detector.py)"]
    end

    subgraph Detectors ["Detection Modules"]
        Combined --> DFA["DFADetector (dfa_detector.py)"]
        Combined --> ML["ModelDetector (model_detector.py)"]
        Combined --> SLM["SLMDetector (slm_detector.py)"]
    end

    subgraph Output ["Score Synthesis"]
        DFA --> Fusion["Weighted Scorer & Policy Rules"]
        ML --> Fusion
        SLM --> Fusion
        Fusion --> Response["JSON Verdict & Audit Details"]
    end

    Response -->|"textContent DOM Updates"| Client
```

### Scoring Rules

In full hybrid mode (`HYBRID_DFA_AND_ML`), the risk score (clamped to `0.0 - 100.0`) is calculated as:

$$\text{Risk Score} = 0.50 \cdot (\text{ML Phishing Prob} \times 100) + 0.35 \cdot \text{DFA Score} + 0.15 \cdot \min(100, \text{URL Anomaly Count} \times 25)$$

Any `CRITICAL` DFA phrase or URL finding sets a minimum score of `75.0`.

| Score Range | `final_classification` | `risk_level` | Dashboard Label |
| :--- | :--- | :--- | :--- |
| `0.0 - 29.9` | `LIKELY_LEGITIMATE` | `LOW` | Likely Legitimate |
| `30.0 - 64.9` | `SUSPICIOUS` | `MODERATE` | Suspicious |
| `65.0 - 79.9` | `PHISHING` | `HIGH` | Potential Phishing |
| `80.0 - 100.0` | `PHISHING` | `CRITICAL` | Potential Phishing |
| N/A (ML offline, 0 DFA hits) | `INCONCLUSIVE` | `LOW_CONFIDENCE` | Analysis Unavailable |

Formal automaton definitions and transition tables are documented in [`docs/architecture.md`](docs/architecture.md).

## Application Workflow

```mermaid
sequenceDiagram
    participant Client as Browser / API Client
    participant API as Flask API (/api/analyze)
    participant DFA as DFADetector
    participant ML as ModelDetector
    participant Fusion as CombinedDetector

    Client->>API: POST JSON {subject, body, sender} or {email_text}
    API->>API: Validate Content-Type, types, and field sizes
    API->>Fusion: analyze(subject, body, sender)
    Fusion->>DFA: Scan word tokens and extracted URLs
    DFA-->>Fusion: Matched phrases, URL anomalies, DFA score
    Fusion->>ML: predict(subject, body, sender)
    ML-->>Fusion: Probabilities, class label, top terms
    Fusion->>Fusion: Compute weighted score and apply safety floor
    Fusion-->>API: Classification, risk score, indicators, reasons
    API-->>Client: 200 OK JSON response
```

## Technology Stack

| Layer | Technology | Role |
| :--- | :--- | :--- |
| Backend | Python 3.10+, Flask (`>=3.0.0`) | Routing, request validation, JSON API, HTML rendering |
| Machine Learning | `scikit-learn` (`>=1.4.0`), `joblib` (`>=1.3.0`) | TF-IDF vectorization, Logistic Regression, model serialization |
| Data Handling | `pandas` (`>=2.2.0`), `numpy` (`>=1.26.0`) | CSV loading, deduplication, stratified splits, feature scoring |
| Pattern Matching | Python (`dfa_detector.py`) | Token trie (`PhraseDFA`) and URL scanner (`URLStructureDFA`) |
| Frontend | HTML5, CSS3, Vanilla JavaScript | Dashboard UI, Fetch API calls, safe DOM updates |
| Testing | `pytest` (`>=8.0.0`) | Unit, API, DFA, and integration tests |

## Project Directory Structure

```text
phishing-email-detection/
├── app.py                      # Flask app factory and REST endpoints
├── combined_detector.py        # Multi-engine orchestration and scoring
├── config.py                   # Thresholds, weights, payload limits, SLM config
├── dfa_detector.py             # PhraseDFA and URLStructureDFA engines
├── model_detector.py           # Model loading, inference, and feature weights
├── slm_detector.py             # Optional SLM interface with prompt isolation
├── train_model.py              # CLI model training and evaluation script
├── requirements.txt            # Python dependencies
├── .gitignore                  # Excludes .venv, caches, .env files, models/*.joblib
├── data/
│   ├── README.md               # Dataset format and external corpus references
│   └── sample_dataset.csv      # Starter labeled CSV dataset
├── docs/
│   ├── architecture.md         # DFA formalism and architecture notes
│   └── screenshots/            # UI screenshots used in this README
├── models/
│   ├── .gitkeep                # Keeps models directory in Git
│   └── phishing_model.joblib   # Trained scikit-learn pipeline (gitignored)
├── static/
│   ├── script.js               # Frontend logic, presets, and DOM rendering
│   └── style.css               # Dashboard styles
├── templates/
│   └── index.html              # Dashboard HTML template
└── tests/
    ├── __init__.py
    ├── test_api.py             # API validation and HTTP error tests
    ├── test_detection.py       # Scenario and disagreement tests
    ├── test_dfa.py             # Phrase and URL DFA tests
    └── test_model.py           # Training, inference, and fallback tests
```

## Installation and Setup

### Prerequisites

- Python 3.10 or higher
- `pip` and `venv`

### Setup Steps

1. Clone the repository:

   ```bash
   git clone https://github.com/sriramprasath1209/phishing-email-detection.git
   cd phishing-email-detection
   ```

2. Create and activate a virtual environment:

   ```bash
   python3 -m venv .venv
   source .venv/bin/activate
   ```

   On Windows PowerShell:

   ```powershell
   .venv\Scripts\Activate.ps1
   ```

3. Install Python packages:

   ```bash
   pip install -r requirements.txt
   ```

4. Generate the ML model artifact:

   Since `models/*.joblib` is ignored in `.gitignore`, a fresh clone does not include `models/phishing_model.joblib`. Train a baseline model using the sample dataset:

   ```bash
   python train_model.py --data data/sample_dataset.csv --output models/phishing_model.joblib
   ```

   You can also point `--data` to a larger external dataset (see [`data/README.md`](data/README.md)). If no model file is present, the application runs in `REDUCED_CAPABILITY_DFA_ONLY` mode.

## Environment Configuration

Configuration values live in [`config.py`](config.py) and can be overridden with environment variables:

| Variable | Default | Description |
| :--- | :--- | :--- |
| `PHISHGUARD_SECRET_KEY` | `dev-phishguard-key-change-in-prod` | Flask secret key; change outside local development |
| `PHISHGUARD_SLM_ENABLED` | `false` | Toggles the optional SLM interface (`true` or `false`) |
| `PHISHGUARD_SLM_MODEL` | `meta-llama/Llama-3.2-1B-Instruct` | Model name reported by `/api/health` and `/api/analyze` |
| `PHISHGUARD_SLM_ENDPOINT` | `""` | Local inference endpoint URL for future SLM calls |

```bash
export PHISHGUARD_SECRET_KEY="change-this-secret-key"
export PHISHGUARD_SLM_ENABLED="false"
```

## Running the Application

### Start the Server

```bash
source .venv/bin/activate
python app.py
```

Flask listens on `http://127.0.0.1:5000` with `debug=False`. Open `http://127.0.0.1:5000` in a browser to use the dashboard.

### Running Tests

```bash
source .venv/bin/activate
pytest tests/ -v
```

The test suite (`tests/test_api.py`, `tests/test_detection.py`, `tests/test_dfa.py`, `tests/test_model.py`) runs 40 tests covering API input validation, DFA transitions, missing-model behavior, detector disagreements, and model inference.

## API Documentation

| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `GET` | `/` | Renders the dashboard (`templates/index.html`) |
| `GET` | `/api/health` | Returns service status and loaded component details |
| `POST` | `/api/analyze` | Analyzes email text and returns a risk score and breakdown |

### `GET /api/health`

```bash
curl -s http://127.0.0.1:5000/api/health
```

```json
{
  "status": "healthy",
  "service": "PhishGuard",
  "version": "1.0.0",
  "components": {
    "dfa_engine": {
      "status": "active",
      "registered_phrases": 80
    },
    "machine_learning_model": {
      "is_loaded": true,
      "model_path": "/path/to/models/phishing_model.joblib",
      "decision_threshold": 0.5,
      "status_message": "Loaded and operational."
    },
    "slm_interface": {
      "is_available": false,
      "model_name": "meta-llama/Llama-3.2-1B-Instruct",
      "enabled": false
    }
  }
}
```

### `POST /api/analyze`

Accepts `application/json` with either separated fields (`subject`, `body`, `sender`) or a single combined string (`email_text`):

```json
{
  "subject": "URGENT: Your account has been suspended",
  "body": "Confirm your password at http://192.168.1.50/verify within 24 hours.",
  "sender": "service-alert@chase-support-sec.xyz"
}
```

```json
{
  "email_text": "URGENT: Your account has been suspended! Confirm your password at http://192.168.1.50/verify."
}
```

Example request:

```bash
curl -s -X POST http://127.0.0.1:5000/api/analyze \
  -H "Content-Type: application/json" \
  -d '{
    "subject": "URGENT: Your account has been suspended",
    "body": "Confirm your password at http://192.168.1.50/verify within 24 hours.",
    "sender": "service-alert@chase-support-sec.xyz"
  }'
```

Example `200 OK` response:

```json
{
  "status": "success",
  "classification": "Potential Phishing",
  "final_classification": "PHISHING",
  "risk_level": "CRITICAL",
  "risk_score": 87.5,
  "operating_mode": "HYBRID_DFA_AND_ML",
  "is_reduced_capability": false,
  "model_prediction": "PHISHING",
  "model_confidence": 0.99,
  "indicators": [
    "URL Anomaly [IP_ADDRESS_HOST]: Host is a raw numerical IP address (192.168.1.50) rather than a registered domain name.",
    "DFA Pattern [Account Threat]: 'account has been suspended' (Alleges account closure to induce panic and compliance.)",
    "DFA Pattern [Credential Harvesting]: 'confirm your password' (Directly prompts the recipient to enter their current password.)"
  ],
  "explanation": "Classified as Potential Phishing with high risk score (88/100) based on multi-factor analysis.",
  "reasons": [
    "URL Anomaly [IP_ADDRESS_HOST]: Host is a raw numerical IP address (192.168.1.50) rather than a registered domain name.",
    "DFA Pattern [Account Threat]: 'account has been suspended' (Alleges account closure to induce panic and compliance.)",
    "DFA Pattern [Credential Harvesting]: 'confirm your password' (Directly prompts the recipient to enter their current password.)",
    "Trained ML Classifier estimated phishing probability of 99.0% (Threshold: 50%, Class: Phishing).",
    "Risk floor elevated to 75+ due to critical DFA security violations."
  ],
  "warnings": [],
  "dfa": {
    "detected_phrases": [],
    "url_findings": [],
    "dfa_risk_score": 100.0,
    "total_transitions": 64,
    "indicators_count": 3,
    "summary": "DFA identified 2 suspicious phrase indicator(s) and 1 URL structural anomal(ies) across 64 state transitions."
  },
  "machine_learning": {
    "is_available": true,
    "raw_label": 1,
    "prediction": "PHISHING",
    "mapped_classification": "Phishing",
    "label_mapping_verified": true,
    "phishing_probability": 0.99,
    "legitimate_probability": 0.01,
    "confidence": 0.99,
    "decision_threshold": 0.5,
    "contributing_features": []
  },
  "slm": {
    "is_available": false,
    "status": "UNAVAILABLE_OR_DISABLED",
    "model_name": "meta-llama/Llama-3.2-1B-Instruct"
  },
  "disclaimer": "Disclaimer: PhishGuard analysis results are heuristic and statistical estimates intended for educational and triage assistance. Automated classifications are not guaranteed to be 100% correct; always verify sensitive requests through out-of-band channels."
}
```

Error responses:

| Status Code | Cause |
| :--- | :--- |
| `400 Bad Request` | Invalid `Content-Type`, malformed JSON, non-string fields, or empty email input |
| `404 Not Found` | Unknown `/api/*` endpoint |
| `405 Method Not Allowed` | Unsupported HTTP method on an endpoint |
| `413 Payload Too Large` | Subject over 500 chars, sender over 320 chars, body over 50,000 chars, or body over 2 MB |
| `500 Internal Server Error` | Unexpected server-side error |

## Dataset Format and Runtime Storage

### Runtime Storage

PhishGuard is stateless and does not use a database. Email payloads are inspected in memory per request and are not saved to disk.

### Training CSV Schema

`train_model.py` expects a UTF-8 CSV file with the following columns:

| Column | Type | Required | Description |
| :--- | :--- | :--- | :--- |
| `text` or `text_combined` | String | Yes | Email subject and body text |
| `label` | Integer | Yes | Binary label (`0` = Legitimate, `1` = Phishing) |

Before training, `train_model.py` drops rows with null values, trims whitespace, removes duplicate texts, splits the data with stratification (`test_size=0.25`, `random_state=42`), and fits the `TfidfVectorizer` only on the training partition.

## Screenshots

### 1. Dashboard Ready State
![PhishGuard Dashboard Ready State](docs/screenshots/dashboard-idle.png)

### 2. Low-Risk Classification (`Likely Legitimate`)
![PhishGuard Legitimate Classification](docs/screenshots/analysis-legitimate.png)

### 3. Moderate-Risk Classification (`Suspicious`)
![PhishGuard Suspicious Classification](docs/screenshots/analysis-suspicious.png)

## Usage

### Web Interface

1. Start the application (`python app.py`) and open `http://127.0.0.1:5000`.
2. Verify the top-right status chips show **Backend Online** and **ML Model Active**.
3. Enter the sender address (optional), subject (optional), and email body, or click one of the **Quick Test Presets**.
4. Click **Analyze Email** to inspect the verdict banner, risk score dial, DFA/ML/SLM cards, matched phrases, URL findings, salient features, and decision rationale.

### Training a Model

```bash
python train_model.py \
  --data data/sample_dataset.csv \
  --output models/phishing_model.joblib \
  --test-size 0.25 \
  --seed 42
```

`train_model.py` builds a pipeline with `TfidfVectorizer(ngram_range=(1, 2), max_features=4000, sublinear_tf=True)` and `LogisticRegression(C=1.5, max_iter=1000, random_state=42, class_weight="balanced")`. External models exported with `max_features=50000`, `strip_accents="unicode"`, and `C=1.0` are also compatible with `ModelDetector`.

### Python Module Usage

```python
from combined_detector import CombinedDetector

detector = CombinedDetector()
result = detector.analyze(
    sender="security@example-alert.xyz",
    subject="Urgent: Verify your account",
    body="Please confirm your password at http://192.168.1.50/login."
)
print(result["final_classification"], result["risk_score"])
```

## Security Considerations

- **DOM Rendering**: `static/script.js` populates all API text and indicators via `textContent` rather than `innerHTML` to prevent XSS.
- **Non-Clickable URLs**: Extracted URLs are rendered as plain text blocks rather than anchor tags.
- **Bounded Execution**: `PhraseDFA` and `URLStructureDFA` run in linear time without backtracking regular expressions, avoiding ReDoS.
- **Payload Limits**: `app.py` and `config.py` enforce JSON-only parsing, string type validation, field length bounds, and a 2 MB request limit.
- **Prompt Isolation**: `SLMDetector.generate_prompt()` isolates untrusted email input inside `<UNTRUSTED_EMAIL_CONTENT>` tags.
- **Triage Disclaimer**: Automated classifications are heuristic and statistical estimates; sensitive requests should always be verified through out-of-band channels.

## Planned Improvements

- Implement live HTTP inference in `SLMDetector.analyze()` against a local Ollama or OpenAI-compatible server via `PHISHGUARD_SLM_ENDPOINT`.
- Add homoglyph normalization and punycode inspection to `PhraseDFA` and `URLStructureDFA`.
- Support raw `.eml` / MIME uploads for header checks (SPF, DKIM, DMARC, and `Reply-To` mismatches).
- Add a `LICENSE` file and a GitHub Actions workflow to run `pytest` automatically.

## Contributing

1. Fork the repository and create a branch (`git checkout -b feat/your-change`).
2. Keep changes focused and preserve existing validation and docstrings.
3. Add or update tests in `tests/` for new behavior.
4. Run the test suite before submitting a pull request:

   ```bash
   pytest tests/ -v
   ```

## License

No `LICENSE` file is currently present in this repository. Add a `LICENSE` file before distributing under an open-source license.

## Author

**Sriram Prasath**
- GitHub: [@sriramprasath1209](https://github.com/sriramprasath1209)
- Repository: [phishing-email-detection](https://github.com/sriramprasath1209/phishing-email-detection)
