"""URLhaus authenticated URL intelligence client."""
import os
from datetime import datetime, timezone
import requests
from dotenv import load_dotenv
load_dotenv()
URLHAUS_API_URL = "https://urlhaus-api.abuse.ch/v1/url/"
def check_urlhaus(url: str) -> dict:
    key = os.getenv("URLHAUS_AUTH_KEY", "").strip()
    if not key:
        return {"status": "not_configured", "message": "URLHAUS_AUTH_KEY is not configured."}
    try:
        response = requests.post(URLHAUS_API_URL, data={"url": url}, headers={"Auth-Key": key}, timeout=15)
        if response.status_code in (401, 403):
            return {"status": "error", "message": f"URLhaus rejected API key (HTTP {response.status_code})."}
        if response.status_code == 429:
            return {"status": "rate_limited", "message": "URLhaus rate limit reached."}
        response.raise_for_status()
        payload = response.json()
        state = payload.get("query_status")
        if state == "no_results":
            return {"status": "success", "listed": False, "checked_at": datetime.now(timezone.utc).isoformat()}
        if state == "ok":
            return {"status": "success", "listed": True, "threat": payload.get("threat"), "url_status": payload.get("url_status"), "date_added": payload.get("date_added"), "checked_at": datetime.now(timezone.utc).isoformat()}
        return {"status": "error", "message": f"Unexpected URLhaus query status: {state!r}."}
    except requests.Timeout:
        return {"status": "error", "message": "URLhaus request timed out."}
    except requests.RequestException as exc:
        return {"status": "error", "message": f"URLhaus network/API error: {exc}"}
    except (ValueError, TypeError):
        return {"status": "error", "message": "URLhaus returned an unexpected response."}
