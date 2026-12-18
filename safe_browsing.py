"""Google Safe Browsing Lookup API v4 integration.

Google documents Safe Browsing API use for non-commercial purposes. For
commercial malicious-URL detection, Google directs users to Web Risk.
"""
import os
from datetime import datetime, timezone

import requests
from dotenv import load_dotenv

load_dotenv()
ENDPOINT = "https://safebrowsing.googleapis.com/v4/threatMatches:find"


def check_safe_browsing(url: str) -> dict:
    api_key = os.getenv("GOOGLE_SAFE_BROWSING_API_KEY", "").strip()
    if not api_key:
        return {
            "status": "not_configured",
            "message": "GOOGLE_SAFE_BROWSING_API_KEY is not configured.",
        }

    body = {
        "client": {
            "clientId": "phishguard-student-project",
            "clientVersion": "2.0.0",
        },
        "threatInfo": {
            "threatTypes": [
                "MALWARE",
                "SOCIAL_ENGINEERING",
                "UNWANTED_SOFTWARE",
                "POTENTIALLY_HARMFUL_APPLICATION",
            ],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": url}],
        },
    }
    try:
        response = requests.post(
            ENDPOINT, params={"key": api_key}, json=body,
            headers={"Content-Type": "application/json"}, timeout=20,
        )
        if response.status_code == 400:
            return {"status": "error", "message": "Google Safe Browsing rejected the request (400); verify API configuration."}
        if response.status_code == 403:
            return {"status": "error", "message": "Google Safe Browsing access denied (403); verify API enablement and key restrictions."}
        if response.status_code == 429:
            return {"status": "rate_limited", "message": "Google Safe Browsing quota/rate limit reached."}
        response.raise_for_status()
        payload = response.json()
        matches = payload.get("matches", [])
        return {
            "status": "success",
            "matched": bool(matches),
            "matches": [
                {
                    "threat_type": item.get("threatType"),
                    "platform_type": item.get("platformType"),
                    "threat_entry_type": item.get("threatEntryType"),
                    "cache_duration": item.get("cacheDuration"),
                }
                for item in matches
            ],
            "checked_at": datetime.now(timezone.utc).isoformat(),
            "source": "Google Safe Browsing",
        }
    except requests.Timeout:
        return {"status": "error", "message": "Google Safe Browsing request timed out."}
    except requests.RequestException as exc:
        return {"status": "error", "message": f"Google Safe Browsing network/API error: {exc}"}
    except (ValueError, TypeError):
        return {"status": "error", "message": "Google Safe Browsing returned an unexpected response."}
