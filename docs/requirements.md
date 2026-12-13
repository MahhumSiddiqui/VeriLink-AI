# VeriLink AI: Requirements Specification

**Version:** 1.0  
**Date:** December 2, 2026  
**SSDLC phase:** 1, Requirements

This document lists everything VeriLink AI must do (functional requirements), how well it must do it (non-functional requirements), how it must protect itself and its users (security requirements), and how attackers might try to misuse it (abuse cases). Every requirement has an ID so it can be traced to its design, code and test.

---

## 1. Purpose and scope

VeriLink AI is a public website that tells anyone whether a link is **Safe**, **Suspicious** or **Fake** before they click it. A machine learning model analyses the text of the link and gives a 0 to 100 risk score with plain-language reasons. Registered users also get scan history, reports and an AI assistant. Administrators manage users, review reports and monitor the model.

**In scope:** the web application, the ML model, the AI assistant, the database, the live Ubuntu server on Azure, and the CI/CD pipeline.

**Out of scope:** browser extension, mobile app, visiting or screenshotting websites, payments.

## 2. Roles

| Role | Description |
| --- | --- |
| Guest | Any visitor who is not signed in. Can scan links with a lower limit. |
| User | A registered person with a verified email. Has history, reports, assistant and settings. |
| Admin | Manages users, reports, allow/block lists, model and audit logs. 2FA is mandatory. Created only from the server. |
| Attacker | Not a role in the system. Used in the abuse cases (section 6) to think like someone trying to break it. |

Priority uses MoSCoW: **Must** (required for submission), **Should** (important, planned), **Could** (only if time allows).

## 3. Functional requirements (FR)

"The system shall…" describes what VeriLink AI does.

### 3.1 Scanning

| ID | Requirement | Priority |
| --- | --- | --- |
| FR-01 | The system shall let any visitor submit a URL from the Home page, and signed-in users from the Dashboard. | Must |
| FR-02 | The system shall accept only `http` or `https` URLs, or a plain domain such as `example.com`, of at most 2,048 characters, and reject anything else with a clear message. | Must |
| FR-03 | The system shall check the domain against the admin's allowlist and blocklist before running the model. An allowlist match scores 0 (Safe); a blocklist match scores 100 (Fake). | Must |
| FR-04 | The system shall extract about 20 numeric features from the URL text only, without visiting the URL. | Must |
| FR-05 | The system shall classify the URL with the trained ML model and produce a calibrated phishing probability. | Must |
| FR-06 | The system shall turn the probability into a 0 to 100 risk score and a verdict: Safe, Suspicious or Fake, using cut-offs tuned on test data (starting at 40 and 70). | Must |
| FR-07 | The system shall show plain-language reasons for each verdict, ranked by importance, and safety advice matching the verdict. | Must |
| FR-08 | For Suspicious and Fake verdicts, the system shall show a clear warning not to enter passwords or personal details on that site. | Must |
| FR-09 | The system shall limit scans to 5 per hour per IP address for guests and 60 per hour for signed-in users. | Must |

### 3.2 Accounts and authentication

| ID | Requirement | Priority |
| --- | --- | --- |
| FR-10 | The system shall let a visitor create an account with name, email and password, and send a single-use verification link valid for 24 hours. The account cannot sign in until it is verified. | Must |
| FR-11 | The system shall require passwords of 15 to 128 characters, block common and leaked passwords, allow pasting, and show a strength meter. | Must |
| FR-12 | The system shall sign users in with email and password, show the same error for a wrong email or a wrong password, and lock the account for 15 minutes after 5 failed attempts. | Must |
| FR-13 | The system shall offer two-factor authentication with an authenticator app (6-digit codes) and 8 one-time recovery codes. It is optional for users and mandatory for admins. | Must |
| FR-14 | The system shall let users reset a forgotten password through a single-use email link valid for 30 minutes, show the same message whether or not the email exists, and end all other sessions after a reset. | Must |
| FR-15 | The system shall end a session after 30 minutes of inactivity or 12 hours in total, and offer "log out of all devices". | Must |
| FR-16 | The system shall email the account owner when the password or 2FA settings change. | Should |
| FR-17 | The system shall let a user permanently delete their account and all its data after re-entering the password. | Must |
| FR-18 | The system shall offer three themes (Dark, Light, Eye care), follow the device's setting on the first visit, and remember the user's choice. | Should |

### 3.3 History, reports and dashboard

| ID | Requirement | Priority |
| --- | --- | --- |
| FR-19 | The system shall save signed-in users' scans and let them list, search, filter by verdict and delete their own scans. | Must |
| FR-20 | The system shall let users export their own history as CSV, with cells escaped so they cannot run as spreadsheet formulas. | Should |
| FR-21 | The system shall let users report a wrong result, suggest the correct label and add a comment. | Must |
| FR-22 | The system shall show signed-in users a dashboard with their scan totals, a chart of verdicts and their recent scans. | Must |

### 3.4 AI assistant

| ID | Requirement | Priority |
| --- | --- | --- |
| FR-23 | The system shall give signed-in users a chat assistant that explains results, gives safety guidance and helps with the website, and politely refuses other topics. | Must |
| FR-24 | The system shall provide an "Explain this result" button on each result that asks the assistant to explain it. | Must |
| FR-25 | When a message contains a link, the system shall scan it with the ML model and give that verdict to the assistant. The assistant shall never decide a verdict itself. | Must |
| FR-26 | The system shall limit the assistant to 20 messages per user per day, a site-wide daily budget kept below the AI provider's free limit (80 with Cloudflare Workers AI, 800 with Groq), and 1,000 characters per message. | Must |
| FR-27 | If the language model service is unavailable, the system shall answer from its own knowledge base instead. | Should |

### 3.5 Administration

| ID | Requirement | Priority |
| --- | --- | --- |
| FR-28 | The system shall show admins site statistics, model performance (scores, confusion matrix, versions) and assistant usage. | Must |
| FR-29 | The system shall let admins search users, activate or deactivate accounts and unlock locked accounts. | Must |
| FR-30 | The system shall let admins approve or reject reports. Approved reports can add the domain to a list and are kept for retraining. | Must |
| FR-31 | The system shall let admins add and remove allowlist and blocklist domains, each with a reason. | Must |
| FR-32 | The system shall let admins view and filter the audit log by user, action and date. | Must |
| FR-33 | The system shall create admin accounts only through a command on the server, never through the website. | Must |
| FR-34 | The system shall publish a Privacy Policy and Terms of Use page. | Must |

## 4. Non-functional requirements (NFR)

"How well" the system must work. Targets are checked in testing (Step 11).

| ID | Category | Requirement |
| --- | --- | --- |
| NFR-01 | Performance | 95% of scans return a result within 2 seconds on the live server. Assistant replies arrive within 10 seconds. |
| NFR-02 | Availability | The site keeps working if the language model or email service fails. The app restarts automatically after a crash. |
| NFR-03 | Usability | A first-time visitor can scan a link in at most 3 clicks, with no technical knowledge. All text uses plain language. |
| NFR-04 | Accessibility | All text meets WCAG AA contrast (at least 4.5:1). Every page works with a keyboard alone and on screens from 320 px wide. |
| NFR-05 | Maintainability | Code is split into modules by feature. Security-critical modules have at least 80% test coverage. |
| NFR-06 | Portability | The app runs on Windows (development) and Ubuntu 26.04 LTS (production) with Python 3.14. |
| NFR-07 | Resource use | The model file is at most 50 MB and the app uses at most 600 MB of memory, to fit the 1 GB server. |
| NFR-08 | Model quality | On the held-out test set: ROC AUC of at least 0.90, and the Fake verdict wrongly flags at most 3% of legitimate links. Measured in [model-report.md](model-report.md). Revised in Step 4: the earlier "95% accuracy" target could only be reached by learning dataset shortcuts (see the model report, section 2). |
| NFR-09 | Privacy | Only necessary data is collected. Chat messages are not stored. Audit logs are kept for 90 days. |
| NFR-10 | Compatibility | The site works in current versions of Chrome, Edge, Firefox and Safari. |

## 5. Security requirements (SR)

Each requirement lists the STRIDE threats it counters (**S**poofing, **T**ampering, **R**epudiation, **I**nformation disclosure, **D**enial of service, **E**levation of privilege) and the matching OWASP category.

### 5.1 Authentication and sessions

| ID | Requirement | STRIDE | OWASP |
| --- | --- | --- | --- |
| SR-01 | Passwords are hashed with Argon2id (19 MiB memory, 2 iterations, 1 thread) with a per-user salt and a server-side pepper. They are never stored, logged or displayed in plain text. | S, I | A04, A07 |
| SR-02 | Passwords follow NIST SP 800-63B: 15 to 128 characters, no forced symbols, and a leaked-password check that sends only the first 5 characters of the password's hash (k-anonymity). | S | A07 |
| SR-03 | Sign-in, sign-up and password reset are rate-limited, and accounts lock for 15 minutes after 5 failed sign-ins. | S, D | A07 |
| SR-04 | Sign-in, sign-up and reset messages never reveal whether an email is registered. | I | A07 |
| SR-05 | 2FA secrets are encrypted with Fernet; recovery codes are stored as hashes; 2FA is mandatory for admins. | S, E | A04, A07 |
| SR-06 | Email verification and reset tokens are at least 256-bit random values, stored only as SHA-256 hashes, single-use and time-limited. | S, T | A07 |
| SR-07 | Session cookies are HttpOnly, Secure and SameSite. A new session starts at sign-in, sessions time out, and a password change ends all other sessions. | S | A07 |
| SR-08 | New accounts must verify their email. Sign-up has a honeypot field and rate limits to block bots. | S, D | A07 |

### 5.2 Access control

| ID | Requirement | STRIDE | OWASP |
| --- | --- | --- | --- |
| SR-09 | Every admin route checks the role on the server and denies access by default. | E | A01 |
| SR-10 | Every request for a scan or report checks that it belongs to the signed-in user. Records use random IDs. | I, E | A01 |
| SR-11 | Every state-changing request carries a valid CSRF token. | T | A01 |
| SR-12 | Redirects after sign-in go only to pages on VeriLink AI itself. | S | A01 |
| SR-13 | The server never sends requests to URLs submitted for scanning. | I, E | A01 |

### 5.3 Input, output and data

| ID | Requirement | STRIDE | OWASP |
| --- | --- | --- | --- |
| SR-14 | All input is validated on the server with type and length limits. | T, D | A05, A06 |
| SR-15 | All output is escaped (Jinja auto-escaping) and a strict Content Security Policy blocks inline and third-party scripts. | T, I | A05 |
| SR-16 | The database is accessed only through the ORM with parameterised queries. | T, I | A05 |
| SR-17 | CSV cells starting with `=`, `+`, `-` or `@` are escaped. | T | A05 |
| SR-18 | Only necessary personal data is collected; users can delete their account; chat messages are not stored. | I | A04 |

### 5.4 Configuration, secrets and errors

| ID | Requirement | STRIDE | OWASP |
| --- | --- | --- | --- |
| SR-19 | All secrets live in an environment file stored outside the project folder, never in code, Git, logs, screenshots or chat. On the server it is readable only by the app's user. | I | A02, A04 |
| SR-20 | The site is served only over HTTPS (TLS 1.2 or newer); plain HTTP redirects to HTTPS. | I, T | A04 |
| SR-21 | Security headers are set: HSTS, Content-Security-Policy, `frame-ancestors 'none'`, X-Content-Type-Options, Referrer-Policy and Permissions-Policy. | I, T | A02 |
| SR-22 | Errors fail securely: the action is refused, debug mode is off in production, and users see one safe error page without technical details. | I | A02, A10 |
| SR-23 | Security events (sign-ins, failures, lockouts, password and 2FA changes, admin actions) are logged with user, action, IP and time, never with passwords or tokens, and kept for 90 days. | R | A09 |

### 5.5 AI and machine learning

| ID | Requirement | STRIDE | OWASP |
| --- | --- | --- | --- |
| SR-24 | The model file's SHA-256 checksum is verified before loading; a mismatch stops the model from loading. | T | A08, ML Top 10 |
| SR-25 | User reports enter retraining only after admin approval, to prevent data poisoning. | T | A08, ML Top 10 |
| SR-26 | The assistant has no tools, actions or database access. | E | LLM06 |
| SR-27 | Emails, phone numbers and card-like numbers are removed from messages before they are sent to the language model. | I | LLM02 |
| SR-28 | Assistant replies are escaped as plain text and links in them are never clickable. | T | LLM05 |
| SR-29 | The assistant's instructions contain no secrets; the API key exists only on the server. | I | LLM07 |
| SR-30 | Assistant use is limited per user and per site, and message and reply lengths are capped. | D | LLM10 |
| SR-31 | Verdicts come only from the ML model; the assistant's answers are grounded in VeriLink AI's own knowledge base. | T | LLM01, LLM09 |

### 5.6 Supply chain, pipeline and server

| ID | Requirement | STRIDE | OWASP |
| --- | --- | --- | --- |
| SR-32 | Dependencies are pinned to exact versions and checked by pip-audit, Dependabot and CodeQL. Frontend libraries, fonts and icons are served from VeriLink AI's own server. | T | A03 |
| SR-33 | CI uses no secrets, runs fork pull requests read-only, and uses only official actions pinned to full commit SHAs. | T, E | A03 |
| SR-34 | Deployment runs only after CI passes and the owner approves. The deploy key can run only the deploy script. | T, E | A08 |
| SR-35 | The server allows SSH by key only, disables root and password login, uses two firewalls with only ports 22, 80 and 443 open, bans repeated SSH failures, installs security updates automatically, and runs the app as a non-root user. | E, D | A02 |

## 6. Abuse cases

How an attacker might try to misuse VeriLink AI, and which requirements stop them.

| ID | As an attacker, I want to… | Stopped by |
| --- | --- | --- |
| AC-01 | guess a user's password by trying thousands of passwords | SR-03, SR-02, SR-05 |
| AC-02 | sign in with passwords leaked from other websites (credential stuffing) | SR-02, SR-03, SR-05 |
| AC-03 | find out which emails are registered from sign-in or reset messages | SR-04 |
| AC-04 | steal the database and crack the passwords | SR-01, SR-19 |
| AC-05 | make the server visit an internal address through the scanner (SSRF) | SR-13 |
| AC-06 | hide a script in a URL so it runs in another user's or the admin's browser (XSS) | SR-15, SR-14 |
| AC-07 | inject SQL through the history search box | SR-16, SR-14 |
| AC-08 | open another user's scan by changing the ID in the link (IDOR) | SR-10 |
| AC-09 | open admin pages as a normal user | SR-09, SR-05 |
| AC-10 | trick a signed-in user's browser into submitting a form (CSRF) | SR-11, SR-07 |
| AC-11 | flood the scanner or sign-up with bots | SR-03, SR-08, FR-09 |
| AC-12 | jailbreak the assistant to reveal its instructions or call a phishing link safe | SR-26, SR-29, SR-31 |
| AC-13 | use up the assistant's daily quota so others can't use it | SR-30 |
| AC-14 | make the assistant show a clickable phishing link | SR-28 |
| AC-15 | send fake reports to poison the model | SR-25 |
| AC-16 | replace the model file with a tampered one | SR-24 |
| AC-17 | hide a formula in a URL that runs when the user opens the CSV export | SR-17 |
| AC-18 | use the sign-in redirect to send users to a phishing page | SR-12 |
| AC-19 | steal secrets from the GitHub repository or CI logs | SR-19, SR-33 |
| AC-20 | get malicious code onto the live server through a pull request | SR-33, SR-34 |
| AC-21 | brute-force SSH on the server | SR-35 |
| AC-22 | read error pages to learn the technology and file paths | SR-22 |
| AC-23 | steal a session cookie through XSS or network sniffing | SR-07, SR-15, SR-20 |
| AC-24 | reuse a password reset link from an old email | SR-06 |

## 7. Traceability to the submitted proposal

Every requirement in the approved AI Lab proposal is covered here.

| Proposal requirement | Covered by |
| --- | --- |
| FR-01 URL submission | FR-01 |
| FR-02 Input validation | FR-02, SR-14 |
| FR-03 Feature extraction | FR-04 |
| FR-04 Classification | FR-05, FR-06 |
| FR-05 Result display | FR-06, FR-07 |
| FR-06 Warning message | FR-08 |
| FR-07 Scan history | FR-19 |
| Security | SR-01 to SR-35 |
| Usability | NFR-03, NFR-04 |
| Performance | NFR-01 |
| Reliability | NFR-02 |
| Maintainability | NFR-05 |
| Portability | NFR-06 |

In Step 11, each requirement will be linked to the code that implements it and the test that proves it (requirements traceability matrix).

## 8. Assumptions and constraints

- Free service limits: about 80 to 100 assistant messages per day (Cloudflare Workers AI free allowance of 10,000 neurons a day), 300 emails per day (Brevo), and a server with about 1 GB of memory (Azure for Students).
- The model analyses URL text only, so results are guidance, not a guarantee.
- The Azure for Students subscription must be renewed each year while studying.
- Development uses at most about 1.5 GB of new space, all on the D: drive.
