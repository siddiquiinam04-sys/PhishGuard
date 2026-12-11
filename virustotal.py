
import os
import base64
import requests
from dotenv import load_dotenv

load_dotenv()

API_KEY = os.getenv("VT_API_KEY")

BASE_URL = "https://www.virustotal.com/api/v3/urls"


def check_url(url):

    if not API_KEY:
        return {
            "success": False,
            "error": "VirusTotal API key not configured."
        }

    url_id = base64.urlsafe_b64encode(
        url.encode()
    ).decode().rstrip("=")

    headers = {
        "x-apikey": API_KEY,
        "accept": "application/json"
    }

    try:
        response = requests.get(
            f"{BASE_URL}/{url_id}",
            headers=headers,
            timeout=20
        )

        if response.status_code == 404:
            return {
                "success": False,
                "error": "No existing VirusTotal report found."
            }

        response.raise_for_status()

        data = response.json()["data"]["attributes"]
        stats = data.get("last_analysis_stats", {})

        return {
            "success": True,
            "malicious": stats.get("malicious", 0),
            "suspicious": stats.get("suspicious", 0),
            "harmless": stats.get("harmless", 0),
            "undetected": stats.get("undetected", 0),
            "total": sum(stats.values())
        }

    except requests.exceptions.RequestException as error:
        return {
            "success": False,
            "error": f"Connection or API error: {error}"
        }

    except (KeyError, ValueError):
        return {
            "success": False,
            "error": "Unexpected VirusTotal response."
        }
