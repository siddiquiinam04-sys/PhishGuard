# PhishGuard — Architecture and Interview Notes

## 30-second project explanation
PhishGuard is a Python-based URL threat-intelligence dashboard. It parses a submitted HTTP/HTTPS URL, checks the exact URL and registered domain against VirusTotal, checks the URL against Google Safe Browsing and URLhaus, then combines the source evidence using explicit rules. It saves investigation records and provider evidence in SQLite. It does not open the submitted website and does not use an arbitrary heuristic score.

## Request flow
1. Streamlit accepts a URL.
2. detector.py validates and parses the URL and extracts hostname, registered domain, subdomain and structural observations.
3. virustotal.py retrieves existing URL and domain reports.
4. safe_browsing.py and urlhaus.py query their respective URL threat datasets.
5. risk_engine.py combines the results using transparent verdict rules.
6. database.py persists source evidence and metadata.
7. Streamlit displays the explanation, individual sources, scan history and CSV export.

## Interview questions
**Why not use a 0–100 score?** The earlier manually weighted URL patterns were not calibrated on a labelled dataset. They are useful observations, not a reliable probability of phishing.

**Why check URL and domain separately?** A domain can have a good reputation while a specific URL path is malicious, or the domain itself can have a poor reputation. These are different objects.

**What does Insufficient Data mean?** A required source was unavailable, not configured, rate-limited, or did not have an existing report. Missing data must not be treated as a clean result.

**Does PhishGuard visit the URL?** No. It parses the URL string and sends lookups to configured reputation providers.

**Why use SQLite?** It stores investigation history and source evidence locally, enabling filtering, review, deletion and CSV export.

**How are API keys handled?** They are loaded from a local .env file, excluded by .gitignore, and never hardcoded in source files.

## Responsible-use limitations
Submitted URLs are shared with configured third-party reputation providers. Do not submit confidential internal URLs without authorization. Provider results may be incomplete or stale. Google Safe Browsing API is documented for non-commercial use. This educational project is not a production security gateway.
