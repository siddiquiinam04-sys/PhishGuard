# PhishGuard — Evidence-Based Phishing URL and Domain Intelligence

PhishGuard is a student cybersecurity project that combines URL parsing,
VirusTotal URL/domain reputation reports, Google Safe Browsing URL threat-list
checks, URLhaus malware intelligence, and a local SQLite evidence history.

## What changed in version 2

- Removed the arbitrary 0–100 heuristic score. Structural URL features are
  shown as observations, not treated as proof.
- Looks up the exact submitted URL and its registered domain separately in
  VirusTotal.
- Checks the submitted URL against Google Safe Browsing threat lists.
- Checks the submitted URL against URLhaus malware intelligence.
- Uses explicit verdict rules and an **Insufficient Data** state.
- Saves source responses, local observations, timestamps, hostname, and
  registered domain.
- Adds automated offline tests.

## Verdict rules

| Verdict | Evidence rule |
|---|---|
| High Risk | Google Safe Browsing returns a threat match, URLhaus lists the URL, or VirusTotal reports one or more malicious detections for the URL/domain. |
| Suspicious | VirusTotal reports one or more suspicious detections, with no stronger malicious match. Unavailable sources are disclosed separately. |
| Low Observed Risk | Required VirusTotal URL/domain lookups and Safe Browsing complete without known matches. URLhaus must succeed without a listing or be unconfigured. |
| Insufficient Data | No positive threat verdict exists, but required sources are unavailable, rate-limited, not configured, or missing a report. A configured URLhaus failure also prevents this verdict from being Low Observed Risk. |

**Important:** Low Observed Risk is not a guarantee of safety. A zero-detection
report does not prove a URL is benign. VirusTotal counts are detections from
participating engines, not a calibrated probability.

## Additional intelligence source

URLhaus checks the submitted URL against its malware URL database.

Configure `URLHAUS_AUTH_KEY` in `.env`. Its key is optional. If omitted, the
dashboard reports URLhaus as not configured. If configured, an API failure
prevents a Low Observed Risk verdict. A URLhaus listing is treated as High Risk.

## Technologies

- Python
- Streamlit
- VirusTotal API v3
- Google Safe Browsing Lookup API v4
- URLhaus API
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

URLhaus is an additional malware-URL source. Its key is optional. If omitted,
the dashboard reports it as not configured. Add a URLhaus Auth-Key to enable
this lookup.

Never commit `.env` or share API keys. Keep `.env.example` as placeholders
only.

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

- VirusTotal retrieves existing URL and domain reports. It does not submit or
  rescan URLs.
- A VirusTotal 404 means no existing report was found; it does not mean the
  object is safe.
- Google Safe Browsing Lookup API checks the submitted URL against Google's
  threat lists.
- URLhaus checks the submitted URL against its malware URL database.
- Google documents Safe Browsing APIs as non-commercial use. Commercial use
  cases should evaluate Google Web Risk instead.
- API errors, missing keys, rate limits, and missing reports remain visible
  as source status rather than being converted into a clean result.

## Security and privacy notes

- PhishGuard does not open or fetch the submitted website itself.
- The submitted URL is sent to configured third-party reputation providers.
  Do not submit private/internal URLs unless permitted by your organization.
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

- Reputation depends on provider coverage, freshness, quotas, and availability.
- Domain reputation is not the same as URL/path reputation.
- Google Safe Browsing checks URLs; VirusTotal also provides domain reputation.
- Structural URL observations can produce false positives. They are not proof
  of phishing.
- This is an educational project, not a replacement for commercial security
  tools or professional incident response.
