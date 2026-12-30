# PhishGuard — Evidence-Based Phishing URL and Domain Intelligence

PhishGuard is a student cybersecurity project that combines URL parsing, VirusTotal URL/domain reputation reports, Google Safe Browsing URL threat-list checks, and a local SQLite evidence history.

## What changed in version 2

- Removed the arbitrary 0–100 heuristic score. Structural URL features are shown as observations, not treated as proof.
- Looks up the exact submitted URL and its registered domain separately in VirusTotal.
- Checks the submitted URL against Google Safe Browsing threat lists.
- Uses explicit verdict rules and an **Insufficient Data** state.
- Saves source responses, local observations, timestamps, hostname, and registered domain.
- Adds automated offline tests.

## Verdict rules

| Verdict | Evidence rule |
|---|---|
| High Risk | Google Safe Browsing returns a threat match, or VirusTotal reports one or more malicious detections for the URL/domain |
| Suspicious | VirusTotal reports one or more suspicious detections and no stronger malicious match was returned |
| Low Observed Risk | URL and domain reputation lookups complete, Safe Browsing completes, and no known matches are returned |
| Insufficient Data | Required sources are not configured, unavailable, rate-limited, or no existing report is available |

**Important:** Low Observed Risk is not a guarantee of safety. A zero-detection report does not prove a URL is benign. VirusTotal counts are detections from participating engines, not a calibrated probability.

## Additional intelligence source

URLhaus checks the submitted URL against its malware URL database. Configure `URLHAUS_AUTH_KEY` in `.env`. Missing URLhaus configuration is shown as optional; an API failure after configuration prevents a clean low-observed-risk result.

## Technologies

- Python
- Streamlit
- VirusTotal API v3
- Google Safe Browsing Lookup API v4
- SQLite
- Requests, python-dotenv, tldextract, pandas, pytest

## Setup (Windows PowerShell)

```powershell
git clone https://github.com/siddiquiinam04-sys/PhishGuard.git
cd PhishGuard

python -m venv .venv
.\.venv\Scripts\Activate.ps1

python -m pip install --upgrade pip
pip install -r requirements.txt

Copy-Item .env.example .env
notepad .env
```

Add your own API keys to `.env`:

```env
VT_API_KEY=your_virustotal_api_key
GOOGLE_SAFE_BROWSING_API_KEY=your_google_safe_browsing_api_key
URLHAUS_AUTH_KEY=your_urlhaus_auth_key
```

URLhaus is an additional malware-URL source. Its key is optional: if omitted, the dashboard reports it as not configured and does not treat that missing optional source as a clean result by itself. Add a URLhaus Auth-Key if you want this lookup enabled.\n\nNever commit `.env` or share API keys. Keep `.env.example` as placeholders only.

## Run

```powershell
python -m streamlit run app.py
```

## Test (no API keys or internet required)

```powershell
pytest -q
```

Optional live VirusTotal connectivity check:

```powershell
python test_virustotal.py
```

## API behavior

- VirusTotal integration retrieves existing URL and domain reports. It does not submit or rescan URLs.
- A VirusTotal 404 means no existing report was found; it does not mean the object is safe.
- Google Safe Browsing Lookup API checks the submitted URL against Google's threat lists.
- Google documents Safe Browsing APIs as non-commercial use. Commercial use cases should evaluate Google Web Risk instead.
- API errors, missing keys, rate limits, and missing reports remain visible as source status rather than being converted into a clean result.

## Security and privacy notes

- PhishGuard does not open or fetch the submitted website itself.
- The submitted URL is sent to configured third-party reputation providers. Do not submit private/internal URLs unless permitted by your organization.
- Avoid placing credentials or sensitive tokens inside URLs.
- Keep API keys in `.env`; `.gitignore` excludes it.

## Project structure

```text
PhishGuard/
├── app.py
├── detector.py
├── virustotal.py
├── safe_browsing.py
├── urlhaus.py
├── risk_engine.py
├── database.py
├── test_detector.py
├── test_risk_engine.py
├── test_urlhaus.py
├── test_virustotal.py
├── requirements.txt
├── .env.example
├── .gitignore
└── README.md
```

## Limitations

- Reputation depends on the coverage, freshness, quotas, and availability of external providers.
- Domain reputation is not the same as URL/path reputation.
- Google Safe Browsing's lookup is URL-oriented; the separate domain reputation view is supplied by VirusTotal.
- Structural URL observations can produce false positives and are not proof of phishing.
- This is an educational project, not a replacement for a commercial secure web gateway, endpoint protection, or incident-response process.
