# PhishGuard v2 — Upgrade and Learning Guide

## Why the old implementation was changed

The previous detector added manually selected points for HTTP, URL length, keywords, hyphens, and other patterns. Those checks can describe suspicious URL characteristics, but they do not prove phishing. A numerical score such as 25/100 can look scientific without being calibrated against a labelled dataset.

Version 2 removes that score. It separates observations from reputation evidence and only issues a low-observed-risk verdict when the configured reputation checks actually completed.

## File-by-file architecture

1. `detector.py` — validates the URL, extracts hostname and registered domain, and reports structural observations. It does not decide the risk verdict.
2. `virustotal.py` — checks the exact URL report and the registered-domain report using VirusTotal API v3. It retrieves existing reports only.
3. `safe_browsing.py` — checks the submitted URL against Google Safe Browsing threat lists.
4. `risk_engine.py` — combines provider evidence using transparent rules. It has no arbitrary weighted score.
5. `database.py` — stores the URL, domain, verdict, source responses, observations, and scan time. It adds new columns to an existing SQLite database without deleting old records.
6. `app.py` — Streamlit user interface, source-by-source evidence, technical JSON, history, and CSV export.
7. `test_detector.py` — tests URL parsing and domain extraction.
8. `test_risk_engine.py` — tests the verdict rules, including incomplete evidence.
9. `test_virustotal.py` — optional live API smoke test; requires a configured API key.
10. `requirements.txt` — only direct project dependencies, not every package from a development machine.

## Verdict logic

- `High Risk`: a Safe Browsing threat match or at least one VirusTotal malicious detection.
- `Suspicious`: at least one VirusTotal suspicious detection, with no stronger malicious match.
- `Low Observed Risk`: URL report, domain report (when applicable), and Safe Browsing all returned successfully, with no known match.
- `Insufficient Data`: one or more required checks are missing, unavailable, rate-limited, or lack an existing report.

This is not a probability. A provider's zero detections are not proof of safety. A domain can be benign while a particular URL path is malicious, which is why the project displays URL and domain reports separately.

## Recommended learning order

1. Read `detector.py`; understand `urlsplit`, hostname, registered domain, IP addresses, IDN/punycode, and URL components.
2. Read `virustotal.py`; understand API keys, GET requests, HTTP status codes, URL-safe Base64 IDs, JSON responses, and rate limits.
3. Read `safe_browsing.py`; understand a POST request, JSON request body, threat types, and match responses.
4. Read `risk_engine.py`; trace each verdict condition and explain why missing data cannot become Low Observed Risk.
5. Read `database.py`; understand SQLite tables, migrations, parameterized queries, and JSON serialization.
6. Read `app.py`; follow the scan flow from user input to provider lookups, verdict, evidence display, and database save.
7. Run tests and explain each test case before adding features.

## Windows setup

Run these commands from the root of the Git repository:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
Copy-Item .env.example .env
notepad .env
```

Add API keys to `.env`:

```env
VT_API_KEY=your_virustotal_api_key
GOOGLE_SAFE_BROWSING_API_KEY=your_google_safe_browsing_api_key
```

Do not paste API keys into chat, screenshots, Git commits, or README files.

Start the app:

```powershell
python -m streamlit run app.py
```

Run the offline test suite:

```powershell
pytest -q
```

## Update the existing GitHub repository

1. Back up your current project folder.
2. Download and extract `PhishGuard-v2.zip`.
3. Copy the extracted project files into the **inner Git repository folder** that contains `.git` (the folder where `git status` works).
4. Do not overwrite your private `.env`. The ZIP does not contain `.env` or `phishguard.db`.
5. In PowerShell, from that repository folder:

```powershell
git status
pytest -q
python -m streamlit run app.py
```

6. If the tests pass and the dashboard works:

```powershell
git add app.py detector.py virustotal.py safe_browsing.py risk_engine.py database.py test_detector.py test_risk_engine.py test_virustotal.py requirements.txt README.md PROJECT_UPGRADE_GUIDE.md .env.example .gitignore
git commit -m "Upgrade PhishGuard to evidence-based URL and domain intelligence"
git push origin main
```

7. Confirm the push:

```powershell
git status
git log -1 --oneline
```

Expected Git status after a successful push: working tree clean and branch up to date with `origin/main`.

If `git push` is rejected because GitHub has newer commits, do not force push. Run `git pull --rebase origin main`, resolve any conflicts, run tests again, then push.

## API and usage limitations

- VirusTotal lookups use the API key associated with your account. Public/free API quotas and permissions may limit requests.
- Google Safe Browsing API is documented for non-commercial use. Google directs commercial use cases to Web Risk.
- Provider results are point-in-time intelligence and can be incomplete or stale.
- Do not submit confidential internal URLs without authorization; reputation providers receive the submitted URL.
- This is an educational project, not a production security gateway.
