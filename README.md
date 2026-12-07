# PhishGuard — Phishing Email Detection System

[![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![Flask](https://img.shields.io/badge/Flask-3.0%2B-000000?logo=flask&logoColor=white)](https://flask.palletsprojects.com/)
[![scikit-learn](https://img.shields.io/badge/scikit--learn-1.4%2B-F7931E?logo=scikit-learn&logoColor=white)](https://scikit-learn.org/)
[![Tests](https://img.shields.io/badge/pytest-40%20passing-10B981)](#running-tests)

**PhishGuard** is a stateless, multi-modal phishing email triage application and REST API that combines formal **Deterministic Finite Automata (DFA)** with an interpretable **TF-IDF + Logistic Regression** machine learning pipeline and a modular **Small Language Model (SLM)** integration interface.

---

## Table of Contents

1. [Project Overview](#project-overview)
2. [Key Features](#key-features)
3. [System Architecture](#system-architecture)
4. [Application Workflow](#application-workflow)
5. [Technology Stack](#technology-stack)
6. [Project Directory Structure](#project-directory-structure)
7. [Installation and Setup](#installation-and-setup)
8. [Environment Configuration](#environment-configuration)
9. [Running the Application](#running-the-application)
10. [API Documentation](#api-documentation)
11. [Data Persistence and Dataset Design](#data-persistence-and-dataset-design)
12. [Screenshots](#screenshots)
13. [Usage Instructions](#usage-instructions)
14. [Security Considerations](#security-considerations)
15. [Future Enhancements](#future-enhancements)
16. [Contribution Guidelines](#contribution-guidelines)
17. [License](#license)
18. [Author](#author)

---

## Project Overview

Email-based social engineering attacks often pair recognizable structural indicators (credential-harvesting phrasing, artificial urgency, IP-based URLs, `@` userinfo spoofing) with broader statistical vocabulary patterns. Relying solely on static rules misses paraphrased lures, while relying solely on a statistical classifier risks missing explicit high-risk payloads.

PhishGuard addresses this by running independent deterministic and statistical detectors in parallel and fusing their outputs into a single transparent **0–100 risk score** with human-readable evidence:

- **Formal DFA Engine (`dfa_detector.py`)**: Executes single-pass, $O(N)$ token-level phrase matching (Aho-Corasick failure-link trie) and character-level URL structural inspection without backtracking.
- **Statistical ML Pipeline (`model_detector.py`, `train_model.py`)**: Evaluates text using a `scikit-learn` `TfidfVectorizer` + `LogisticRegression` pipeline and surfaces the top salient n-grams driving each prediction.
- **Conservative Decision Fusion (`combined_detector.py`)**: Combines ML probability, DFA phrase severity, and URL anomaly penalties, enforces a safety floor ($\ge 75.0$) on critical DFA violations, and degrades gracefully to a reduced-capability mode when no ML artifact is present.
- **Modular SLM Interface (`slm_detector.py`)**: Provides an injection-hardened prompt boundary design (`<UNTRUSTED_EMAIL_CONTENT>`) ready to connect to a local SLM inference server.

---

## Key Features

### Implemented Capabilities

- **Multi-Token Phrase DFA (`PhraseDFA`)**: Compiles 25 threat phrases across 80 prefix states into an Aho-Corasick-style automaton covering *Credential Harvesting*, *Financial Fraud*, *Urgency & Pressure*, *Account Threat*, *Delivery Lure*, and *Reward Lure* categories with `CRITICAL`, `HIGH`, `MEDIUM`, and `LOW` severity weights.
- **Character-Level URL Structural DFA (`URLStructureDFA`)**: Extracts candidate URLs and inspects authority and host structure for raw IPv4 addresses (`IP_ADDRESS_HOST`), `@` userinfo spoofing (`USERINFO_SPOOFING`), percent/hex obfuscation (`HEX_OBFUSCATION`), non-standard ports (`UNUSUAL_PORT`, excluding 80, 443, and 8080), excessive subdomains ($\ge 5$ labels), and disposable/suspicious TLDs (`.xyz`, `.top`, `.tk`, `.ml`, `.ga`, `.cf`, `.gq`, `.work`, `.click`, `.rest`, `.buzz`, `.loan`, `.fit`, `.icu`).
- **Explainable ML Classification (`ModelDetector`)**: Computes calibrated `Phishing` vs. `Legitimate` probabilities (`0` = Legitimate, `1` = Phishing) and ranks top contributing unigrams/bigrams by $\text{TF-IDF}(w) \times \beta_w$.
- **Disagreement Resolution & Safety Floor**: Logs explicit warnings when deterministic DFA signals and statistical ML probabilities diverge, and enforces a minimum risk score of `75.0` (`65.0` threshold for `PHISHING`) whenever `CRITICAL` phrase or URL indicators trigger.
- **Reduced Capability Mode**: If `models/phishing_model.joblib` is missing or fails to load, the engine transparently switches to `REDUCED_CAPABILITY_DFA_ONLY` and marks clean-looking inputs as `INCONCLUSIVE` (`Analysis Unavailable`) rather than falsely reporting them as safe.
- **Interactive Cybersecurity Dashboard**: Dark-themed Flask UI featuring backend/model health indicators, four quick-test presets, a verdict banner with a 0–100 risk score dial, per-engine breakdown cards, salient feature chips, and an audit trail.
- **Reproducible Training Pipeline (`train_model.py`)**: Supports CSV training datasets (`text` or `text_combined`, plus binary `label`) with deduplication, stratified train/test splitting, evaluation reporting, and `joblib` serialization.

### Scaffolded / Planned Interface

- **Small Language Model (`SLMDetector`)**: Currently provides configuration flags, availability reporting, and prompt-isolation formatting (`<UNTRUSTED_EMAIL_CONTENT>`). When disabled (the default), it reports `UNAVAILABLE_OR_DISABLED`; live HTTP inference calls to an external Ollama/vLLM server are not yet wired into `SLMDetector.analyze()`.

---

## System Architecture

```mermaid
graph TD
    Client["Web Dashboard / REST Client"] -->|"HTTP GET / POST JSON"| Flask["Flask Application (app.py)"]

    subgraph Validation ["Input Validation & Guards"]
        Flask -->|"Content-Type & Length Checks"| Combined["CombinedDetector (combined_detector.py)"]
    end

    subgraph Engines ["Multi-Modal Detection Engines"]
        Combined --> DFA["DFADetector (dfa_detector.py)<br/>PhraseDFA + URLStructureDFA"]
        Combined --> ML["ModelDetector (model_detector.py)<br/>TF-IDF + LogisticRegression"]
        Combined --> SLM["SLMDetector (slm_detector.py)<br/>Optional / Scaffolded Interface"]
    end

    subgraph Synthesis ["Decision Synthesis"]
        DFA --> Fusion["Weighted Scorer & Disagreement Policy"]
        ML --> Fusion
        SLM --> Fusion
        Fusion --> Response["Structured JSON Verdict & Rationale"]
    end

    Response -->|"Safe textContent DOM Rendering"| Client
```

### Decision Scoring Logic

When the trained ML model is loaded (`HYBRID_DFA_AND_ML`), the combined risk score on a `0.0–100.0` scale is computed as:

$$\text{Risk Score} = 0.50 \cdot (\text{ML Phishing Prob} \times 100) + 0.35 \cdot \text{DFA Score} + 0.15 \cdot \min(100, \text{URL Anomaly Count} \times 25)$$

If any `CRITICAL` DFA phrase or URL anomaly is detected, the score is floored at `75.0`.

| Score Range | `final_classification` | `risk_level` | Dashboard Label |
| :--- | :--- | :--- | :--- |
| `0.0 – 29.9` | `LIKELY_LEGITIMATE` | `LOW` | Likely Legitimate |
| `30.0 – 64.9` | `SUSPICIOUS` | `MODERATE` | Suspicious |
| `65.0 – 79.9` | `PHISHING` | `HIGH` | Potential Phishing |
| `80.0 – 100.0` | `PHISHING` | `CRITICAL` | Potential Phishing |
| N/A (ML offline, 0 DFA hits) | `INCONCLUSIVE` | `LOW_CONFIDENCE` | Analysis Unavailable |

For formal automaton definitions and state transition tables, see [`docs/architecture.md`](docs/architecture.md).

---

## Application Workflow

```mermaid
sequenceDiagram
    participant User as User / API Client
    participant API as Flask API (/api/analyze)
    participant DFA as DFADetector
    participant ML as ModelDetector
    participant Fusion as CombinedDetector

    User->>API: POST JSON {subject, body, sender} or {email_text}
    API->>API: Validate Content-Type, types, and length limits
    API->>Fusion: analyze(subject, body, sender)
    Fusion->>DFA: Scan normalized tokens & extracted URLs
    DFA-->>Fusion: matched phrases, URL anomalies, dfa_risk_score
    Fusion->>ML: predict(subject, body, sender)
    ML-->>Fusion: class probabilities, prediction, salient n-grams
    Fusion->>Fusion: Apply weights, safety floor, and disagreement checks
    Fusion-->>API: Structured verdict, risk_score, indicators, reasons
    API-->>User: 200 OK JSON response
```

---

## Technology Stack

| Layer | Technology | Purpose |
| :--- | :--- | :--- |
| **Backend & API** | Python 3.10+, Flask (`>=3.0.0`) | Application factory, REST API endpoints, validation, template rendering |
| **Machine Learning** | `scikit-learn` (`>=1.4.0`), `joblib` (`>=1.3.0`) | TF-IDF vectorization, Logistic Regression inference, model serialization |
| **Data Processing** | `pandas` (`>=2.2.0`), `numpy` (`>=1.26.0`) | Dataset ingestion, deduplication, stratified splitting, feature contribution math |
| **Pattern Engine** | Pure Python (`dfa_detector.py`) | Custom `PhraseDFA` (Aho-Corasick trie) and `URLStructureDFA` state machines |
| **Frontend** | HTML5, Vanilla CSS3, Vanilla ES6+ JavaScript | Responsive dark dashboard, Fetch API client, XSS-safe DOM updates |
| **Testing** | `pytest` (`>=8.0.0`) | Unit, API validation, DFA, ML pipeline, and scenario tests |

---

## Project Directory Structure

```text
phishing-email-detection/
├── app.py                      # Flask application factory and REST API endpoints
├── combined_detector.py        # Multi-modal fusion engine and scoring policy
├── config.py                   # Thresholds, weights, payload limits, and SLM env config
├── dfa_detector.py             # PhraseDFA and URLStructureDFA implementations
├── model_detector.py           # Joblib model loader, inference, and feature attribution
├── slm_detector.py             # Modular prompt-isolated SLM interface (optional)
├── train_model.py              # CLI training script with anti-leakage data hygiene
├── requirements.txt            # Python package requirements
├── .gitignore                  # Ignores .venv, caches, .env files, and models/*.joblib
├── data/
│   ├── README.md               # Dataset schema and external corpora guide
│   └── sample_dataset.csv      # Starter labeled CSV dataset for baseline training/testing
├── docs/
│   └── architecture.md         # Mathematical DFA specification and design documentation
├── models/
│   ├── .gitkeep                # Preserves models/ directory in version control
│   └── phishing_model.joblib   # Trained scikit-learn Pipeline artifact (gitignored)
├── static/
│   ├── script.js               # Dashboard controller, presets, health polling, safe rendering
│   └── style.css               # Charcoal/teal dashboard theme styling
├── templates/
│   └── index.html              # Main web dashboard template
└── tests/
    ├── __init__.py
    ├── test_api.py             # REST endpoint and HTTP error handling tests
    ├── test_detection.py       # Scenario, boundary validation, and disagreement tests
    ├── test_dfa.py             # Token phrase DFA and URL structural DFA tests
    └── test_model.py           # Model missing-state, training, and inference tests
```

---

## Installation and Setup

### Prerequisites

- **Python**: 3.10 or higher
- **pip** and **venv**

### Steps

1. **Clone the repository**

   ```bash
   git clone https://github.com/sriramprasath1209/phishing-email-detection.git
   cd phishing-email-detection
   ```

2. **Create and activate a virtual environment**

   ```bash
   python3 -m venv .venv
   source .venv/bin/activate
   ```

   On Windows PowerShell:

   ```powershell
   .venv\Scripts\Activate.ps1
   ```

3. **Install dependencies**

   ```bash
   pip install -r requirements.txt
   ```

4. **Ensure a trained ML model is present**

   Because `models/*.joblib` is excluded in `.gitignore`, a freshly cloned repository does not contain `models/phishing_model.joblib`. You can either:

   - **Train a baseline model** from the included starter dataset (`data/sample_dataset.csv`):

     ```bash
     python train_model.py --data data/sample_dataset.csv --output models/phishing_model.joblib
     ```

   - **Or train on an external dataset** (see [Data Persistence and Dataset Design](#data-persistence-and-dataset-design) and [`data/README.md`](data/README.md)) and save the exported `scikit-learn` pipeline to `models/phishing_model.joblib`.

   > If `models/phishing_model.joblib` is omitted, the application still runs in `REDUCED_CAPABILITY_DFA_ONLY` mode using deterministic phrase and URL rules.

---

## Environment Configuration

Application settings are centralized in [`config.py`](config.py). The following environment variables are supported:

| Variable | Default | Description |
| :--- | :--- | :--- |
| `PHISHGUARD_SECRET_KEY` | `dev-phishguard-key-change-in-prod` | Flask secret key; override in non-local deployments |
| `PHISHGUARD_SLM_ENABLED` | `false` | Enables the modular SLM interface (`true` / `false`) |
| `PHISHGUARD_SLM_MODEL` | `meta-llama/Llama-3.2-1B-Instruct` | Target SLM identifier reported by `/api/health` and `/api/analyze` |
| `PHISHGUARD_SLM_ENDPOINT` | `""` | Inference server URL for future local SLM integration |

Example shell configuration:

```bash
export PHISHGUARD_SECRET_KEY="replace-with-random-secret"
export PHISHGUARD_SLM_ENABLED="false"
```

---

## Running the Application

### Start the Web Server

```bash
source .venv/bin/activate
python app.py
```

By default, Flask binds to `http://127.0.0.1:5000` (`debug=False`). Open `http://127.0.0.1:5000` in a browser to access the dashboard.

### Running Tests

Run the full automated suite with `pytest`:

```bash
source .venv/bin/activate
pytest tests/ -v
```

The test suite (`tests/test_api.py`, `tests/test_detection.py`, `tests/test_dfa.py`, `tests/test_model.py`) covers 40 test cases across API validation, DFA state transitions, missing-model fallback behavior, disagreement resolution, and model training/inference.

---

## API Documentation

| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `GET` | `/` | Serves the web dashboard (`templates/index.html`) |
| `GET` | `/api/health` | Returns service health and component readiness |
| `POST` | `/api/analyze` | Evaluates an email payload and returns risk score, verdict, and evidence |

### `GET /api/health`

Checks Flask readiness, active DFA state count, ML model load status, and SLM configuration.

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

Accepts `application/json` payloads in either of two formats:

1. **Multi-field format**:

   ```json
   {
     "subject": "URGENT: Your account has been suspended",
     "body": "Confirm your password at http://192.168.1.50/verify within 24 hours.",
     "sender": "service-alert@chase-support-sec.xyz"
   }
   ```

2. **Unified text format**:

   ```json
   {
     "email_text": "URGENT: Your account has been suspended! Confirm your password at http://192.168.1.50/verify."
   }
   ```

**Example Request**

```bash
curl -s -X POST http://127.0.0.1:5000/api/analyze \
  -H "Content-Type: application/json" \
  -d '{
    "subject": "URGENT: Your account has been suspended",
    "body": "Confirm your password at http://192.168.1.50/verify within 24 hours.",
    "sender": "service-alert@chase-support-sec.xyz"
  }'
```

**Example Response (`200 OK`)**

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

**Error Responses**

| Status Code | Condition |
| :--- | :--- |
| `400 Bad Request` | Non-JSON `Content-Type`, malformed JSON, invalid field types, or empty/whitespace-only email input |
| `404 Not Found` | Unknown `/api/*` route |
| `405 Method Not Allowed` | Unsupported HTTP verb (e.g., `GET /api/analyze`) |
| `413 Payload Too Large` | Subject `> 500` chars, sender `> 320` chars, body `> 50,000` chars, or HTTP payload `> 2 MB` |
| `500 Internal Server Error` | Unhandled server exception |

---

## Data Persistence and Dataset Design

### Stateless Runtime (No Database)

PhishGuard does **not** use a relational or NoSQL database. Submitted emails are processed strictly in memory during each HTTP request and are not written to disk or persisted across sessions.

### Training Dataset Schema

The training pipeline (`train_model.py`) accepts UTF-8 CSV files with the following schema:

| Column | Type | Required | Description |
| :--- | :--- | :--- | :--- |
| `text` or `text_combined` | String | Yes | Combined email subject and body content |
| `label` | Integer | Yes | Ground-truth class (`0` = Legitimate / Ham, `1` = Phishing) |

To prevent data leakage during training, `train_model.py` strips whitespace, drops missing rows, deduplicates identical email bodies before splitting, uses a stratified train/test split (`test_size=0.25`, `random_state=42`), and fits the `TfidfVectorizer` exclusively on the training partition.

---

## Screenshots

> Save the dashboard screenshots to `docs/screenshots/` to render them directly on GitHub.

### 1. Dashboard Ready State
![PhishGuard Dashboard Ready State](docs/screenshots/dashboard-idle.png)

### 2. Low-Risk Classification (`Likely Legitimate`)
![PhishGuard Legitimate Classification](docs/screenshots/analysis-legitimate.png)

### 3. Moderate-Risk Classification (`Suspicious`)
![PhishGuard Suspicious Classification](docs/screenshots/analysis-suspicious.png)

---

## Usage Instructions

### Using the Web Dashboard

1. Start the server with `python app.py` and open `http://127.0.0.1:5000`.
2. Confirm the top-right status chips report **Backend Online** and **ML Model Active**.
3. Enter a **Sender Email Address** (optional), **Email Subject** (optional), and **Email Body Content**, or select one of the **Quick Test Presets** (*Legitimate Team Sync*, *Bank Account Lock*, *Courier Delivery Scam*, *Executive Wire Fraud*).
4. Click **Analyze Email** to inspect the verdict banner, 0–100 risk score dial, DFA/ML/SLM component metrics, detected phrases, flagged URLs, salient n-grams, and decision audit trail.

### Training a Custom Classifier

```bash
python train_model.py \
  --data data/sample_dataset.csv \
  --output models/phishing_model.joblib \
  --test-size 0.25 \
  --seed 42
```

- `train_model.py` builds a `Pipeline` using `TfidfVectorizer(ngram_range=(1, 2), max_features=4000, sublinear_tf=True)` and `LogisticRegression(C=1.5, max_iter=1000, random_state=42, class_weight="balanced")`.
- The locally evaluated 2.3 MB `models/phishing_model.joblib` artifact (when trained on larger external corpora such as `phishing_email.csv`) uses `max_features=50000`, `strip_accents="unicode"`, and `C=1.0`.

### Direct Python Integration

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

---

## Security Considerations

- **XSS Prevention**: All server-returned strings, indicators, and URLs are rendered into the DOM exclusively via `textContent` in `static/script.js` (never `innerHTML`).
- **Link Defanging**: Extracted URLs are displayed strictly as non-clickable text blocks so analysts cannot accidentally trigger malicious links.
- **ReDoS Resistance**: Multi-token phrase matching and URL structural checks run through explicit deterministic state machines (`PhraseDFA`, `URLStructureDFA`) rather than backtracking regular expressions.
- **Request Boundary Enforcement**: `app.py` and `config.py` enforce JSON content types, strict string type checks, character limits (`500` subject, `320` sender, `50,000` body), and a `2 MB` HTTP body limit (`MAX_CONTENT_LENGTH`).
- **Prompt Injection Isolation**: `SLMDetector.generate_prompt()` wraps untrusted email text inside `<UNTRUSTED_EMAIL_CONTENT>` boundary tags and instructs the model to treat it strictly as passive data.
- **Operational Scope**: PhishGuard is a triage and research tool; automated predictions are probabilistic/heuristic and should be paired with out-of-band verification for sensitive requests.

---

## Future Enhancements

- Connect `SLMDetector.analyze()` to a local OpenAI-compatible or Ollama HTTP endpoint (`PHISHGUARD_SLM_ENDPOINT`) to enable live semantic intent and coercion scoring.
- Expand `PhraseDFA` and `URLStructureDFA` with homoglyph/unicode normalization and punycode domain inspection.
- Add `.eml` / MIME raw header parsing (SPF, DKIM, DMARC, and `Reply-To` mismatch inspection).
- Add a dedicated `LICENSE` file and CI workflow (GitHub Actions) to run `pytest` on pull requests.

---

## Contribution Guidelines

1. Fork the repository and create a feature branch (`git checkout -b feat/your-feature`).
2. Keep changes focused and preserve existing docstrings and validation guarantees.
3. Add or update unit/integration tests under `tests/` for any new behavior.
4. Verify all tests pass before opening a pull request:

   ```bash
   pytest tests/ -v
   ```

---

## License

No `LICENSE` file is currently committed in this repository. Add a `LICENSE` file (such as MIT) before publishing or distributing under an open-source license.

---

## Author

**Sriram Prasath**
- GitHub: [@sriramprasath1209](https://github.com/sriramprasath1209)
- Repository: [phishing-email-detection](https://github.com/sriramprasath1209/phishing-email-detection)
