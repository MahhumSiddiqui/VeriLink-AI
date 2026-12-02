# VeriLink AI

**Verify before you click.** VeriLink AI is an AI-based fake website detection system. Paste any link and it tells you whether the link is **Safe**, **Suspicious** or **Fake**, before you open it.

> **Status:** in active development as an AI Lab project. Follow the progress in the commit history.

## What it does

- Gives any link a 0 to 100 risk score, a verdict and plain-language reasons
- Uses a machine learning classifier trained on 235,795 real and phishing URLs
- Includes an AI assistant that explains results and gives safety guidance
- Protects accounts with Argon2id password hashing and two-factor authentication
- Offers scan history, reports, an admin panel and three themes (Dark, Light, Eye care)

## Security by design

VeriLink AI is built following the Secure Software Development Lifecycle (SSDLC), with a STRIDE threat model and controls mapped to the OWASP Top 10:2025 and the OWASP Top 10 for LLM Applications 2025. The server never opens the links it checks; it only analyses their text.

![VeriLink AI system architecture](docs/images/architecture.svg)

## Documentation

| Document | SSDLC phase | Contents |
| --- | --- | --- |
| [Requirements](docs/requirements.md) | 1. Requirements | 34 functional, 10 non-functional and 35 security requirements, 24 abuse cases |
| [Design](docs/design.md) | 2. Design | Architecture, CI/CD, data flow diagrams, database design, STRIDE threat model (34 threats) |
| [Model report](docs/model-report.md) | 3. Implementation (AI) | Dataset bias analysis, 3-model comparison, calibration, tuned cut-offs, cross-dataset tests |

## AI model at a glance

- Trained on 242,303 URLs from two datasets (2020 and 2023), after removing a dataset shortcut that made a naive model look 99% accurate.
- Logistic Regression beat Decision Tree and Random Forest in 5-fold cross-validation.
- Calibrated risk score from 0 to 100, with Safe / Suspicious / Fake cut-offs tuned on separate data.
- Full results: [docs/model-report.md](docs/model-report.md).

## Tech stack

Python 3.14 · Flask · SQLite · scikit-learn · Groq API · Gunicorn · Nginx · Ubuntu 26.04 LTS on Azure

## Dataset

Two public datasets, both licensed CC BY 4.0 (full citations in the [model report](docs/model-report.md)):

- PhiUSIIL Phishing URL Dataset, UCI Machine Learning Repository (Prasad & Chandra, 2024)
- Web page phishing detection dataset (Hannousse & Yahiouche, 2021)

The data is not stored in this repository. `python -m ml.download_data` downloads it and verifies each file's SHA-256 fingerprint.

## Reporting a vulnerability

Please report security problems privately. See [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE)
