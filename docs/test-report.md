# VeriLink AI: Test Report

SSDLC phase 4 (Testing). Prepared in Step 11 on December 13, 2026. Every number below can be reproduced with the commands in section 2.

## 1. Summary

| Check | Result | Target |
| --- | --- | --- |
| Automated tests (pytest) | **260 passed**, 0 failed | All pass |
| Code covered by tests | **91%** overall | At least 85% (CI gate) |
| Security-critical code covered | **91%** (lowest module 87%) | At least 80% (NFR-05, CI gate) |
| Code security scan (Bandit) | **0 issues** (medium and high) | 0 |
| Known vulnerable packages (pip-audit) | **0** | 0 |
| Scan speed (real model, 320 scans) | 95% under **13.5 ms**, median 9.5 ms | 95% under 2,000 ms (NFR-01) |
| Memory while scanning | **249 MB** peak | At most 600 MB (NFR-07) |
| Model quality (held-out test set) | ROC AUC **0.945**; "Fake" given to **0.2%** of real sites | ROC AUC ≥ 0.90; at most 3% (NFR-08) |
| Every page at 320 px wide | **16 of 16** pages without sideways scrolling | No sideways scrolling (NFR-04) |
| Text contrast, all 3 themes | Every pair **at least 4.5:1** | WCAG AA, 4.5:1 (NFR-04) |

Speed and memory were measured on the development laptop (Linux virtual machine). They are measured again on the Azure server in Step 12.

## 2. How to run the tests

```bash
python -m pytest                                  # all automated tests
python -m coverage run -m pytest                  # the same, measuring coverage
python -m coverage report                         # coverage table (fails under 85%)
bandit -r app ml scripts -ll                      # code security scan
pip-audit -r requirements.txt                     # known vulnerable packages
python -m scripts.benchmark                       # scan speed with the real model (NFR-01)
```

CI runs the first five on every pull request (`.github/workflows/ci.yml`). A pull request cannot be merged until they pass (branch ruleset on `main`). The tests need no secrets, no internet and no real model file: they create throw-away keys, a temporary database, a tiny test model and a pretend AI service.

## 3. Test suites

| File | Tests | What it checks |
| --- | --- | --- |
| `tests/test_app.py` | 41 | Settings and secrets, security headers, error pages, CSRF, database rules, sessions, admin access, audit log |
| `tests/test_auth.py` | 47 | Argon2id, password rules, leaked passwords, sign-up and verification, lockout, 2FA, recovery codes, reset, settings |
| `tests/test_features.py` | 23 | URL validation and the features the model reads (no network calls) |
| `tests/test_scanner.py` | 24 | Verdicts, red flags, lists, model fingerprint check, limits, history, CSV, reports, ownership |
| `tests/test_assistant.py` | 35 | Assistant guardrails (OWASP Top 10 for LLMs), limits, fallback, AI client |
| `tests/test_admin.py` | 35 | Admin access, dashboard, users, report review, lists, audit filters |
| `tests/test_ui.py` | 20 | Privacy & Terms, footer links, contrast, page structure, navigation, chart text alternatives |
| `tests/test_security.py` | 31 | Abuse cases tested across every route (section 4), leaked-password check, email, AI client failures |
| `tests/test_quality.py` | 4 | Model quality gates from the committed model card (NFR-07, NFR-08, SR-24) |

**Route-wide tests.** Several security tests walk through every route of the app instead of a fixed list, so a page added later cannot skip a protection by accident:

- every state-changing route refuses a request without a CSRF token, for guests, users and admins;
- every page that is not on the short public list asks for sign-in or refuses guests;
- every admin route refuses normal users (pages and actions);
- every public page sends the security headers.

## 4. Security test cases (abuse cases)

| Abuse case | Tests that prove it is stopped |
| --- | --- |
| AC-01 guess passwords | `test_account_locks_after_five_failures_even_for_the_right_password`, `test_sign_in_is_rate_limited`, `test_wrong_2fa_codes_count_toward_lockout` |
| AC-02 credential stuffing | `test_leaked_password_check_sends_only_five_characters`, `test_only_five_characters_of_the_password_hash_leave_the_server`, the 2FA tests |
| AC-03 find registered emails | `test_wrong_password_and_unknown_email_give_the_same_message`, `test_forgot_password_gives_the_same_answer_for_unknown_emails`, `test_sign_up_with_existing_email_looks_the_same_and_warns_the_owner`, `test_resend_verification_gives_the_same_answer_for_every_email` |
| AC-04 crack stolen passwords | `test_passwords_are_stored_as_argon2id_with_owasp_settings`, `test_pepper_is_needed_to_check_a_password`, `test_secrets_are_not_copied_into_environment` |
| AC-05 SSRF through the scanner | `test_scanner_never_opens_the_link`, `test_feature_extraction_makes_no_network_calls` |
| AC-06 XSS | `test_scripts_in_names_and_links_are_shown_as_text`, `test_a_script_in_a_report_cannot_run_in_the_admin_browser`, `test_scanned_link_is_shown_as_text_never_as_a_link`, `test_csp_allows_no_inline_scripts_and_pages_have_none` |
| AC-07 SQL injection | `test_sql_injection_in_search_boxes_is_harmless` (7 payloads, user and admin search boxes), `test_user_search_matches_name_or_email_literally` |
| AC-08 IDOR | `test_other_users_cannot_see_delete_or_report_a_scan`, `test_another_users_scan_cannot_be_opened_changed_or_exported`, `test_other_users_scans_cannot_be_explained` |
| AC-09 admin pages as a user | `test_every_admin_route_refuses_normal_users`, `test_every_admin_page_is_closed_to_guests_and_users`, `test_admin_must_turn_on_2fa` |
| AC-10 CSRF | `test_every_state_changing_route_needs_a_csrf_token` (every POST route, 3 kinds of visitor) |
| AC-11 bots and flooding | `test_guests_get_5_scans_per_hour_and_users_60`, `test_honeypot_blocks_bots_silently`, `test_sign_in_is_rate_limited` |
| AC-12 jailbreak the assistant | `test_prompt_injection_is_refused_before_reaching_the_model`, `test_injection_hidden_in_earlier_messages_is_also_refused`, `test_leaked_instructions_are_never_shown`, `test_answer_cannot_call_a_fake_link_safe` |
| AC-13 use up the AI quota | `test_daily_limit`, `test_site_wide_budget_protects_the_free_limit`, `test_too_many_blocked_attempts_pause_the_assistant` |
| AC-14 clickable phishing link | `test_links_and_formatting_are_removed_from_answers` |
| AC-15 poison the model | `test_only_approved_reports_are_exported_for_retraining`, `test_rejecting_a_report_changes_no_list_and_cannot_be_repeated` |
| AC-16 swap the model file | `test_tampered_model_file_is_refused`, `test_model_card_cannot_point_outside_the_model_folder`, `test_model_card_can_be_trusted_by_the_loader` |
| AC-17 CSV formula | `test_csv_export_has_only_own_scans_and_cannot_run_formulas`, `test_only_approved_reports_are_exported_for_retraining` |
| AC-18 open redirect | `test_next_page_must_be_on_verilink` |
| AC-19 secrets in GitHub or CI | `test_secrets_generator_refuses_project_folder`, `test_secrets_generator_creates_private_file_and_never_prints_values`; CI uses no secrets; GitHub secret scanning and push protection |
| AC-20 malicious pull request | Branch ruleset (CI must pass), SHA-pinned actions, read-only CI token; deployment approval in Step 12 |
| AC-21 SSH brute force | Server hardening in Step 12 (SR-35) |
| AC-22 learn from error pages | `test_500_hides_internal_details`, `test_404_shows_friendly_page`, `test_errors_answer_in_json_when_asked` |
| AC-23 steal a session cookie | `test_production_cookies_are_locked_down`, `test_session_from_another_browser_is_rejected`, `test_hsts_only_in_production` |
| AC-24 reuse a reset link | `test_reset_flow_signs_out_everywhere_and_link_works_once`, `test_reset_link_expires_after_30_minutes`, `test_tokens_are_stored_only_as_hashes` |

## 5. Requirements traceability

| Requirements | Where they are tested |
| --- | --- |
| FR-01 to FR-09 (scanning) | `test_scanner.py`, `test_features.py` |
| FR-10 to FR-18 (accounts, 2FA, sessions, themes) | `test_auth.py`, `test_app.py`, `test_ui.py` (themes and contrast) |
| FR-19 to FR-22 (history, CSV, reports, dashboard) | `test_scanner.py`, `test_ui.py` |
| FR-23 to FR-27 (assistant) | `test_assistant.py`, `test_security.py` (AI client) |
| FR-28 to FR-33 (administration) | `test_admin.py`, `test_auth.py` (`create-admin`) |
| FR-34 (Privacy & Terms) | `test_ui.py` |
| SR-01 to SR-08 (authentication) | `test_auth.py`, `test_app.py`, `test_security.py` |
| SR-09 to SR-13 (access control) | `test_security.py` (route-wide), `test_admin.py`, `test_scanner.py` |
| SR-14 to SR-18 (input, output, data) | `test_security.py`, `test_features.py`, `test_scanner.py`, `test_app.py` |
| SR-19 to SR-23 (configuration, errors, logging) | `test_app.py`, `test_security.py`, `test_admin.py` |
| SR-24 to SR-31 (AI and ML) | `test_scanner.py`, `test_assistant.py`, `test_admin.py`, `test_quality.py` |
| SR-32, SR-33 (supply chain, CI) | CI: pip-audit, Bandit, CodeQL, Dependabot, SHA-pinned actions |
| SR-20, SR-34, SR-35 (HTTPS, deployment, server) | Step 12, on the live server |
| NFR-01, NFR-07 (speed, memory) | `scripts/benchmark.py` (section 1); re-measured on the server in Step 12 |
| NFR-02 (keeps working when a service fails) | `test_ai_down_answers_from_the_knowledge_base`, `test_email_problems_never_crash_the_request`, `test_padding_rows_never_count_and_an_outage_does_not_block_sign_up`, `test_lists_still_work_when_the_model_is_missing` |
| NFR-03 (scan in at most 3 clicks) | The scan box is on the home page: paste and press "Check link" (1 click) |
| NFR-04 (accessibility) | `test_theme_colours_meet_wcag_aa_contrast`, `test_pages_have_a_language_one_main_heading_and_a_skip_link`, `test_charts_have_a_text_alternative`; 320 px check of 16 pages in headless Chrome |
| NFR-05 (coverage) | CI coverage gate (section 1) |
| NFR-08 (model quality) | `test_model_meets_the_quality_targets`, [model report](model-report.md) |
| NFR-09 (privacy) | `test_guest_can_check_a_link_and_nothing_is_stored`, `test_old_audit_entries_are_purged`, assistant tests (messages are not stored) |

## 6. Problems found and fixed during testing

| Found in | Problem | Fix |
| --- | --- | --- |
| Step 10 contrast test | The Light theme's teal (#0D9488) gave only 3.5:1 contrast for small text | Darkened to #0F766E (5.1:1 on the page, 5.5:1 on cards); the test now guards every theme |
| Step 10, 320 px check | A hidden table label made the lists page scroll sideways on phones | Tables keep hidden labels inside their own scroll area |
| Step 10 screenshots | The "Why" box was empty for scans without warning signs | It now explains where the score comes from |
| Step 9 screenshots | Wide model tables were cut off on the admin dashboard | Two-column layout for the model section |
| Step 8 manual test | The AI provider (GitHub Models) had been retired | Switched to Cloudflare Workers AI; clearer error for non-JSON replies |

The new route-wide security tests in this step found no further problems.

## 7. Still to test on the live server (Step 12)

- OWASP ZAP baseline scan of the live site (headers, cookies, common web flaws).
- HTTPS setup (TLS 1.2 or newer, HTTP redirects to HTTPS), checked with an online TLS test.
- `python -m scripts.benchmark` on the server, and memory use of the running app (NFR-01, NFR-07).
- Server hardening checks: SSH by key only, firewall ports, automatic updates (SR-35), and the deployment approval step (SR-34).
