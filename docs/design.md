# VeriLink AI: Design Specification

**Version:** 1.0  
**Date:** December 2, 2026  
**SSDLC phase:** 2, Design  
**Based on:** [requirements.md](requirements.md) (FR, NFR, SR and AC IDs below refer to it)

This document shows how VeriLink AI is built and where it could be attacked, before any application code is written. It contains the architecture, the CI/CD pipeline, data flow diagrams with trust boundaries, the database design, a full STRIDE threat model, the module design and the key design decisions.

Diagrams are either Mermaid (text that GitHub draws as a picture) or SVG (a vector image stored as text), so all of them are version-controlled like code. PNG copies for presentations are in [`images/`](images/).

---

## 1. System architecture

Every visitor passes two firewalls and Nginx before reaching the app. Only the Flask app talks to outside services, always over HTTPS. Secrets are read from a protected file outside the code folder.

![VeriLink AI system architecture](images/architecture.svg)

| Component | Role | Key protections |
| --- | --- | --- |
| Firewalls | Allow only SSH (22), HTTP (80) and HTTPS (443) | Azure network security group + UFW, fail2ban on SSH |
| Nginx | Front door: HTTPS, redirects HTTP to HTTPS, limits request size and rate | TLS 1.2/1.3, HSTS, Let's Encrypt certificate |
| Gunicorn | Runs the Python app | Listens only on localhost, so only Nginx can reach it |
| Flask app | All features, split into 5 modules | CSRF, auto-escaping, CSP, role and ownership checks |
| SQLite | All stored data (9 tables) | ORM queries only, `chmod 600`, daily backup |
| ML model | Classifies URLs | SHA-256 checksum verified before loading |
| Knowledge base | Trusted safety articles for the assistant | Written by us, read-only |
| Secrets file | Keys and passwords | Outside the code folder, `chmod 600`, never in Git |

## 2. CI/CD pipeline

Only checked, approved code can reach the live server.

```mermaid
flowchart LR
    DEV["Developer laptop<br/>Windows, D: drive"] -->|"git push"| PR["GitHub<br/>branch + pull request"]
    PR --> CI["CI checks<br/>pytest, Bandit,<br/>pip-audit, CodeQL"]
    CI -->|"all checks pass"| MERGE["Merge into main"]
    CI -->|"a check fails"| FIX["Fix and push again"]
    MERGE --> GATE{"Owner approves<br/>production deploy?"}
    GATE -->|"yes"| CD["CD job<br/>restricted deploy key"]
    GATE -->|"no"| HOLD["Nothing deployed"]
    CD -->|"runs deploy script only"| SRV["Azure VM<br/>live site"]
```

## 3. Data flow diagrams (DFDs)

A DFD shows how data moves between people, processes and storage. **Trust boundaries** (dashed boxes) mark where data crosses from a less-trusted area into a more-trusted one. Attacks happen at these crossings, so the threat model in section 5 is built on these diagrams.

**DFD symbols:** rectangle = external entity (outside our control), circle = process (code that handles data), cylinder = data store, arrow = data flow.

### 3.1 Level 0: context diagram

The whole system as one process, with everything it talks to.

```mermaid
flowchart LR
    GUEST["Guest"] <-->|"URL in · verdict out"| SYS(("VeriLink AI<br/>web application"))
    USER["User"] <-->|"credentials, URLs, questions · results, answers"| SYS
    ADMINU["Admin"] <-->|"admin actions · stats, logs"| SYS
    GH["GitHub CI/CD"] -->|"approved deployment"| SYS
    SYS <-->|"redacted question · answer"| LLM["Cloudflare Workers AI"]
    SYS -->|"verification, reset, alert emails"| BREVO["Brevo email"]
    SYS <-->|"hash prefix · matching endings"| HIBP["Have I Been Pwned"]
```

### 3.2 Level 1: inside the application

![VeriLink AI level 1 data flow diagram with trust boundaries](images/dfd-level1.svg)

A data store drawn with a double left line is the same store drawn again, so lines don't have to cross the diagram (a standard DFD convention).

| Trust boundary | What crosses it | Main controls |
| --- | --- | --- |
| TB1 Internet to server | Every request from a browser | Firewalls, HTTPS, Nginx limits, CSRF, validation, rate limits |
| TB2 Server to third parties | Questions to the AI model API (Cloudflare Workers AI, zero data retention), emails to Brevo, hash prefixes to HIBP | HTTPS/TLS, PII redaction, only the minimum data sent |
| TB3 OS file permissions | Reading the secrets file | File outside the code folder, `chmod 600`, read once at start |
| TB4 Admin zone | Admin actions | Role check on every admin route, mandatory 2FA, audit logging |

## 4. Database design (ERD)

The database has 9 tables. Passwords, tokens and recovery codes are stored only as hashes. Pages use the random `public_id`, never the internal `id`, so record numbers can't be guessed.

```mermaid
erDiagram
    USERS ||--o{ SCANS : "makes"
    USERS ||--o{ REPORTS : "files"
    USERS ||--o{ RECOVERY_CODES : "has"
    USERS ||--o{ AUTH_TOKENS : "receives"
    USERS ||--o{ AUDIT_LOGS : "triggers"
    USERS ||--o{ ASSISTANT_USAGE : "uses"
    USERS ||--o{ DOMAIN_LISTS : "adds"
    SCANS ||--o{ REPORTS : "is reported in"
    MODEL_VERSIONS ||--o{ SCANS : "scores"

    USERS {
        int id PK
        string public_id UK "random"
        string name
        string email UK
        string password_hash "Argon2id"
        string role "user or admin"
        bool is_verified
        bool is_active
        string totp_secret_enc "Fernet encrypted"
        bool totp_enabled
        int failed_logins
        datetime locked_until
        string session_token "rotated to log out everywhere"
        string theme "dark, light or eyecare"
        datetime created_at
        datetime last_login_at
    }
    RECOVERY_CODES {
        int id PK
        int user_id FK
        string code_hash
        datetime used_at
    }
    AUTH_TOKENS {
        int id PK
        int user_id FK
        string purpose "verify_email or reset_password"
        string token_hash UK "SHA-256"
        datetime expires_at
        datetime used_at
        datetime created_at
    }
    SCANS {
        int id PK
        string public_id UK "random"
        int user_id FK "empty for guests"
        text url
        string domain
        string verdict "safe, suspicious or fake"
        int risk_score "0 to 100"
        string decided_by "model, allowlist or blocklist"
        text reasons "list of reasons"
        int model_version_id FK
        datetime created_at
    }
    REPORTS {
        int id PK
        string public_id UK "random"
        int scan_id FK
        int user_id FK "reporter"
        string suggested_label
        text comment
        string status "pending, approved or rejected"
        int reviewed_by FK "admin"
        datetime reviewed_at
        datetime created_at
    }
    DOMAIN_LISTS {
        int id PK
        string domain UK
        string list_type "allow or block"
        text reason
        int added_by FK "admin"
        datetime created_at
    }
    AUDIT_LOGS {
        int id PK
        int user_id FK "empty if unknown"
        string action
        string ip_address
        text details "never secrets"
        datetime created_at
    }
    MODEL_VERSIONS {
        int id PK
        string version UK
        string algorithm
        text metrics "accuracy, precision, recall, F1"
        string sha256
        bool is_active
        datetime trained_at
    }
    ASSISTANT_USAGE {
        int id PK
        int user_id FK
        date day
        int message_count
        int blocked_count
    }
```

**Design notes**

- `ASSISTANT_USAGE` has one row per user per day (unique on `user_id` + `day`). Chat text is never stored.
- `SCANS.user_id` is empty for guest scans, and guest scans store no IP address.
- Deleting an account deletes the user's scans, reports, tokens, recovery codes and usage rows. Audit log entries keep the action but lose the link to the user.
- `AUDIT_LOGS` rows older than 90 days are deleted automatically.

## 5. STRIDE threat model

### 5.1 Method

We use **STRIDE-per-element**: each element of the Level 1 DFD is checked against the STRIDE threats that apply to its type.

| DFD element type | S | T | R | I | D | E |
| --- | --- | --- | --- | --- | --- | --- |
| External entity | ✓ | | ✓ | | | |
| Process | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| Data store | | ✓ | ✓ (logs) | ✓ | ✓ | |
| Data flow | | ✓ | | ✓ | ✓ | |

Each threat gets a risk rating from **likelihood × impact**, before controls (inherent risk) and after controls (residual risk):

| Likelihood ↓ / Impact → | Low | Medium | High |
| --- | --- | --- | --- |
| **High** | Medium | High | High |
| **Medium** | Low | Medium | High |
| **Low** | Low | Low | Medium |

### 5.2 Threats

| ID | Element | STRIDE | Threat | Inherent risk | Mitigation | Residual risk |
| --- | --- | --- | --- | --- | --- | --- |
| T-01 | User | S | Attacker signs in with a guessed or leaked password | High | SR-01, SR-02, SR-03, SR-05 | Low |
| T-02 | Admin | S | Attacker takes over an admin account | High | SR-05 (mandatory 2FA), SR-03, FR-33 | Low |
| T-03 | User | R | User denies changing settings or deleting data | Low | SR-23 | Low |
| T-04 | Admin | R | Admin denies approving a report or deactivating a user | Medium | SR-23 | Low |
| T-05 | P1 Authentication | S | Session cookie stolen and reused | High | SR-07, SR-15, SR-20 | Low |
| T-06 | P1 Authentication | I | Sign-in or reset messages reveal which emails exist | High | SR-04 | Low |
| T-07 | P1 Authentication | D | Brute force or reset-email flooding | High | SR-03, SR-08 | Low |
| T-08 | P1 Authentication | T | Reset or verification token reused or guessed | High | SR-06 | Low |
| T-09 | P2 Scanner | I, E | Submitted URL makes the server call internal addresses (SSRF) | High | SR-13 (server never fetches URLs) | Low |
| T-10 | P2 Scanner | T | Script hidden in a URL runs later in a user's or admin's browser (XSS) | High | SR-15, SR-14 | Low |
| T-11 | P2 Scanner | D | Flood of scans or very long input | High | FR-09, SR-14, Nginx limits | Low |
| T-12 | P2 Scanner | T | URL crafted to fool the model (evasion) | High | Allow/block lists, red-flag features, reports, retraining | **Medium** |
| T-13 | P3 Assistant | E | Prompt injection tries to make the assistant act | High | SR-26 (no tools or powers), SR-31 | Low |
| T-14 | P3 Assistant | I | Assistant leaks its instructions or other data | Medium | SR-29, SR-27 | Low |
| T-15 | P3 Assistant | T | Reply contains a harmful link or HTML | Medium | SR-28 | Low |
| T-16 | P3 Assistant | D | Daily LLM quota drained by one user | High | SR-30, FR-27 fallback | Low |
| T-17 | P3 Assistant | T | Assistant gives wrong safety advice | High | SR-31 (verdicts from the model, answers from our knowledge base), "AI can make mistakes" note | **Medium** |
| T-18 | P4 History | I, E | User opens another user's scan by changing the ID (IDOR) | High | SR-10 | Low |
| T-19 | P4 History | T | Forged request deletes a user's scans (CSRF) | Medium | SR-11, SR-07 | Low |
| T-20 | P4 History | T | Formula in a URL runs when the CSV is opened | Medium | SR-17 | Low |
| T-21 | P4 Reports | T | Fake reports poison the model | High | SR-25 | Low |
| T-22 | P5 Administration | E | Normal user reaches admin functions | High | SR-09, TB4 | Low |
| T-23 | D1 Users | I | Database stolen and passwords cracked | Medium | SR-01 (Argon2id + pepper kept outside the database), SR-05, SR-19 | Low |
| T-24 | D1 Users | T | SQL injection changes records | High | SR-16 | Low |
| T-25 | D4 Audit logs | T, R | Attacker deletes logs to hide actions | Low | No delete feature, file permissions, backups | Low |
| T-26 | D4 Audit logs | I | Secrets or passwords written into logs | High | SR-23 | Low |
| T-27 | D5 Model file | T | Model file replaced with a tampered one | Medium | SR-24 | Low |
| T-28 | D7 Secrets file | I | Secrets read by other accounts, tools or AI assistants, or committed to Git | High | SR-19, GitHub push protection | Low |
| T-29 | Browser to server flow | I, T | Traffic sniffed or changed in transit | High | SR-20 (HTTPS, HSTS) | Low |
| T-30 | Server to AI model API flow | I | Personal data sent to a third party | Medium | SR-27, Privacy Policy | Low |
| T-31 | Server (SSH) | S, E | SSH brute force or root takeover | High | SR-35 | Low |
| T-32 | CI/CD flow | T, E | Malicious pull request or action reaches production | High | SR-33, SR-34 | Low |
| T-33 | Dependencies | T | Vulnerable or malicious package | High | SR-32 | **Medium** |
| T-34 | All processes | I | Error pages reveal code, paths or versions | Medium | SR-22 | Low |

### 5.3 Summary

| | Count |
| --- | --- |
| Threats identified | 34 |
| Inherent risk High / Medium / Low | 23 / 9 / 2 |
| Residual risk Medium | 3 (T-12, T-17, T-33) |
| Residual risk Low | 31 |

**Accepted residual risks** (reduced but impossible to remove completely):

- **T-12 Model evasion:** any ML model can be fooled by new tricks. Reduced by allow/block lists, user reports and retraining.
- **T-17 Imperfect AI advice:** an LLM can still word advice badly. Reduced because verdicts never come from the LLM, answers are grounded in our knowledge base, and users see an "AI can make mistakes" note.
- **T-33 Supply chain:** a package can have a flaw nobody knows about yet (zero-day). Reduced by pinning, pip-audit, Dependabot and CodeQL, and by keeping dependencies few.

## 6. Module design

The app uses the Flask **application factory** pattern (one function builds the app with its settings) and **blueprints** (separate modules for each feature area).

| Module | Responsibility | Requirements |
| --- | --- | --- |
| `app/__init__.py` | Builds the app, registers modules and security headers | SR-21, SR-22 |
| `app/config.py` | Reads secrets from the file named in `VERILINK_ENV_FILE`; refuses to start if any are missing | SR-19 |
| `app/extensions.py` | Database, login manager, CSRF, rate limiter, security headers | SR-03, SR-11, SR-21 |
| `app/models.py` | The 9 database tables | Section 4 |
| `app/main/` | Home, Privacy and Terms, error page | FR-01, FR-34, SR-22 |
| `app/auth/` | Sign-up, verification, sign-in, 2FA, reset, sessions, settings | FR-10 to FR-18 |
| `app/scanner/` | Validation, list check, prediction, results, history, CSV, reports | FR-01 to FR-09, FR-19 to FR-22 |
| `app/assistant/` | Chat, PII redaction, retrieval, AI model client (Cloudflare Workers AI, Groq optional), quotas, fallback | FR-23 to FR-27 |
| `app/admin/` | Admin dashboard, users, scans and reports, lists, audit logs | FR-28 to FR-33 |
| `app/security/` | Password hashing, tokens, role decorator, audit logger, validators | SR-01 to SR-23 |
| `ml/features.py` | Feature extraction, shared by training and the live app | FR-04 |
| `ml/train.py` | Training, comparison, calibration, threshold tuning | FR-05, FR-06, NFR-08 |

**Why this split:** each module has one job, can be tested on its own, and the whole admin module is protected by a single role check that runs before every admin request (deny by default).

**Security order of every request:**

1. Nginx: HTTPS, rate and size limits.
2. Flask, before the route runs: session check, CSRF check, rate limiter.
3. Route: role check and ownership check.
4. Input validation.
5. Business logic and ORM queries.
6. Template rendering with auto-escaping.
7. Response: security headers (CSP, HSTS and the rest).

## 7. Key design decisions

| ID | Decision | Why | Rejected alternative |
| --- | --- | --- | --- |
| D-01 | SQLite database | One small server, no extra service or memory, protected by file permissions; the ORM allows a later move to PostgreSQL | PostgreSQL: another service on a 1 GB server |
| D-02 | The LLM explains but never decides verdicts | LLMs can hallucinate; a tested classifier gives measurable results | The LLM classifying URLs |
| D-03 | The server never opens submitted URLs | Removes SSRF and keeps the server away from malicious pages | Fetching page content (more signals, much more risk) |
| D-04 | Server-rendered pages (Jinja) | Less JavaScript to attack, auto-escaping, strict CSP is easy | A single-page app in React |
| D-05 | Argon2id for passwords | Memory-hard, OWASP's first choice; bcrypt cuts passwords at 72 bytes, below our 128-character limit | bcrypt, PBKDF2 |
| D-06 | Features computed from the raw URL | The same code in training and live scans; no data leakage | Using the dataset's ready-made columns |
| D-07 | Calibrated probabilities | A score of 80 means about 80% of similar links are phishing | Raw model scores |
| D-08 | Secrets file outside the project folder | Least privilege: editors, backups and AI assistants can't read it | `.env` inside the project |
| D-09 | Self-hosted fonts, icons and scripts | Strict CSP, no third-party tracking, smaller supply chain | Loading from CDNs |
| D-10 | Ubuntu 26.04 LTS with Python 3.14 | Same Python on laptop and server; support until 2031 | Ubuntu 24.04 with Python 3.12 |
| D-11 | Random public IDs in links | Records can't be guessed by counting | Sequential IDs in links |
| D-12 | Public repository with CI/CD and an approval gate | Free security scanning, automatic checks, no unreviewed deployment | Private repository with manual checks |
