# PhishGuard — Evidence-Based Phishing URL and Domain Intelligence

PhishGuard is a student cybersecurity project that combines URL parsing, VirusTotal URL/domain reputation reports, Google Safe Browsing URL threat-list checks, and a local SQLite evidence history.

## Current capabilities

- Analyzes URL structure and extracts hostname, registered domain, and subdomain.
- Looks up the exact submitted URL and registered domain separately in VirusTotal.
- Checks the submitted URL against Google Safe Browsing threat lists.
- Preserves provider responses and separates URL-level evidence from domain-level evidence.
- Uses conservative verdicts rather than an arbitrary numerical risk score.
- Stores scan history locally in SQLite and includes offline automated tests.

## Verdict definitions

| Verdict | Meaning |
|---|---|
| Threat Detected | Google Safe Browsing returned a threat-list match for the submitted URL. |
| Suspicious | VirusTotal returned one or more malicious or suspicious detections for the exact URL and/or registered domain. The affected scope is shown separately. |
| No Threat Detected | All configured checks returned usable results without a known match. This is not a guarantee that the URL is safe. |
| Inconclusive | One or more required sources were unavailable, incomplete, or had no usable report. |

**Important interpretation:** VirusTotal detections are third-party engine results, not a calibrated probability or independent proof. A domain-level detection is attributed to the registered domain; it does not automatically establish that every URL on that domain is malicious. A Google Safe Browsing match is shown as a URL threat-list match. No automated lookup can guarantee that a URL is safe.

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
```

Never commit `.env` or share API keys. Keep `.env.example` as placeholders only.

## Run

```powershell
python -m streamlit run app.py
```

## Test (no API keys or internet required)

```powershell
pytest -q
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
├── risk_engine.py
├── database.py
├── test_detector.py
├── test_risk_engine.py
├── test_api_clients.py
├── test_database.py
├── requirements.txt
└── .env.example
```

## Limitations

- Reputation depends on provider coverage, freshness, quotas, and availability.
- Domain reputation is not the same as exact URL/path reputation.
- Google Safe Browsing's lookup is URL-oriented; the separate domain reputation view is supplied by VirusTotal.
- Structural URL observations can produce false positives and are not proof of phishing.
- This educational project is not a replacement for a commercial secure web gateway, endpoint protection, or incident-response process.
