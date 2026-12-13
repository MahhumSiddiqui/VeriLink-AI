# VeriLink AI

[![CI](https://github.com/MahhumSiddiqui/VeriLink-AI/actions/workflows/ci.yml/badge.svg)](https://github.com/MahhumSiddiqui/VeriLink-AI/actions/workflows/ci.yml)

**Verify before you click.** VeriLink AI is an AI-based fake website detection system. Paste any link and it tells you whether the link is **Safe**, **Suspicious** or **Fake**, before you open it.

> **Status:** in active development as an AI Lab project. Follow the progress in the commit history.

## What it does

- Gives any link a 0 to 100 risk score, a verdict and plain-language reasons
- Uses a machine learning classifier trained on 235,795 real and phishing URLs
- Includes an AI assistant that explains results and gives safety guidance
- Protects accounts with Argon2id password hashing and two-factor authentication
- Offers scan history, reports, an AI safety assistant, an admin panel, a Privacy & Terms page and three themes (Dark, Light, Eye care), and works on screens from 320 px wide

## Security by design

VeriLink AI is built following the Secure Software Development Lifecycle (SSDLC), with a STRIDE threat model and controls mapped to the OWASP Top 10:2025 and the OWASP Top 10 for LLM Applications 2025. The server never opens the links it checks; it only analyses their text.

![VeriLink AI system architecture](docs/images/architecture.svg)

## Documentation

| Document | SSDLC phase | Contents |
| --- | --- | --- |
| [Requirements](docs/requirements.md) | 1. Requirements | 34 functional, 10 non-functional and 35 security requirements, 24 abuse cases |
| [Design](docs/design.md) | 2. Design | Architecture, CI/CD, data flow diagrams, database design, STRIDE threat model (34 threats) |
| [Model report](docs/model-report.md) | 3. Implementation (AI) | Dataset bias analysis, 3-model comparison, calibration, tuned cut-offs, cross-dataset tests |
| [Test report](docs/test-report.md) | 4. Testing | 260 automated tests, 91% coverage, abuse cases and requirements traced to tests, speed and accessibility checks |

## AI model at a glance

- Trained on 242,303 URLs from two datasets (2020 and 2023), after removing a dataset shortcut that made a naive model look 99% accurate.
- Logistic Regression beat Decision Tree and Random Forest in 5-fold cross-validation.
- Calibrated risk score from 0 to 100, with Safe / Suspicious / Fake cut-offs tuned on separate data.
- Full results: [docs/model-report.md](docs/model-report.md).

## Tech stack

Python 3.14 · Flask · SQLite · scikit-learn · Cloudflare Workers AI · Gunicorn · Nginx · Ubuntu 26.04 LTS on Azure

## Run it on your computer

Needs Python 3.14 and Git.

```bash
git clone https://github.com/MahhumSiddiqui/VeriLink-AI.git
cd VeriLink-AI
python -m venv .venv
# Windows: .venv\Scripts\activate    Linux/macOS: source .venv/bin/activate
python -m pip install -r requirements-dev.txt
python -m scripts.generate_secrets   # creates ../VeriLink-secrets/.env (outside the project, values never shown)
flask db upgrade                      # builds the database from the migration files
flask create-admin                    # optional: the only way to create an admin account
flask run                             # open http://127.0.0.1:5000
```

While email settings are empty on your computer, verification and reset emails are printed in the terminal instead of being sent.

Every pull request runs the tests (with a coverage gate), the Bandit security linter and a pip-audit vulnerability check in GitHub Actions. CodeQL code scanning, Dependabot and secret scanning are also enabled.

## Dataset

Two public datasets, both licensed CC BY 4.0 (full citations in the [model report](docs/model-report.md)):

- PhiUSIIL Phishing URL Dataset, UCI Machine Learning Repository (Prasad & Chandra, 2024)
- Web page phishing detection dataset (Hannousse & Yahiouche, 2021)

The data is not stored in this repository. `python -m ml.download_data` downloads it and verifies each file's SHA-256 fingerprint.

## Reporting a vulnerability

Please report security problems privately. See [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE)
