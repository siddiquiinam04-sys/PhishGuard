"""VirusTotal v3 lookups for the exact URL and its registered domain.

This module retrieves existing reports only. It does not submit or rescan URLs.
"""
import base64
import os
from datetime import datetime, timezone

import requests
from dotenv import load_dotenv

load_dotenv()
BASE_URL = "https://www.virustotal.com/api/v3"
TIMEOUT = 20


def _request_report(path: str) -> dict:
    api_key = os.getenv("VT_API_KEY", "").strip()
    if not api_key:
        return {"status": "not_configured", "message": "VT_API_KEY is not configured."}

    headers = {"x-apikey": api_key, "accept": "application/json"}
    try:
        response = requests.get(f"{BASE_URL}/{path}", headers=headers, timeout=TIMEOUT)
        if response.status_code == 404:
            return {"status": "not_found", "message": "VirusTotal has no existing report for this object."}
        if response.status_code == 401:
            return {"status": "error", "message": "VirusTotal rejected the API key (401 Unauthorized)."}
        if response.status_code == 403:
            return {"status": "error", "message": "VirusTotal denied this request (403 Forbidden); check API permissions or quota."}
        if response.status_code == 429:
            return {"status": "rate_limited", "message": "VirusTotal rate limit or quota reached (429)."}
        response.raise_for_status()
        payload = response.json()
        attrs = payload.get("data", {}).get("attributes", {})
        stats = attrs.get("last_analysis_stats", {})
        return {
            "status": "success",
            "stats": {
                "malicious": int(stats.get("malicious", 0)),
                "suspicious": int(stats.get("suspicious", 0)),
                "harmless": int(stats.get("harmless", 0)),
                "undetected": int(stats.get("undetected", 0)),
                "timeout": int(stats.get("timeout", 0)),
            },
            "last_analysis_date": attrs.get("last_analysis_date"),
            "reputation": attrs.get("reputation"),
            "categories": attrs.get("categories", {}),
            "source": "VirusTotal",
        }
    except requests.Timeout:
        return {"status": "error", "message": "VirusTotal request timed out."}
    except requests.RequestException as exc:
        return {"status": "error", "message": f"VirusTotal network/API error: {exc}"}
    except (ValueError, TypeError):
        return {"status": "error", "message": "VirusTotal returned an unexpected response."}


def check_url(url: str) -> dict:
    """Retrieve an existing URL report using its URL-safe base64 identifier."""
    url_id = base64.urlsafe_b64encode(url.encode("utf-8")).decode("ascii").rstrip("=")
    result = _request_report(f"urls/{url_id}")
    result["object_type"] = "url"
    return result


def check_domain(domain: str) -> dict:
    """Retrieve an existing registered-domain report."""
    result = _request_report(f"domains/{domain}")
    result["object_type"] = "domain"
    return result


def check_url_and_domain(url: str, domain: str, is_ip: bool = False) -> dict:
    url_report = check_url(url)
    domain_report = (
        {"status": "not_applicable", "message": "The host is an IP address; domain reputation lookup was skipped."}
        if is_ip else check_domain(domain)
    )
    return {
        "url_report": url_report,
        "domain_report": domain_report,
        "checked_at": datetime.now(timezone.utc).isoformat(),
    }
