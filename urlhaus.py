
import os
import requests
from dotenv import load_dotenv

load_dotenv()

URLHAUS_API_URL = "https://urlhaus-api.abuse.ch/v1/url/"

def check_urlhaus(url):
    api_key = os.getenv("URLHAUS_AUTH_KEY")

    if not api_key:
        return {
            "status": "error",
            "message": "URLhaus API key is missing."
        }

    headers = {
        "Auth-Key": api_key
    }

    try:
        response = requests.post(
            URLHAUS_API_URL,
            data={"url": url},
            headers=headers,
            timeout=15
        )

        if response.status_code != 200:
            return {
                "status": "error",
                "message": f"URLhaus returned HTTP {response.status_code}."
            }

        data = response.json()

        if data.get("query_status") == "no_results":
            return {
                "status": "success",
                "listed": False,
                "message": "URL not found in URLhaus."
            }

        if data.get("query_status") == "ok":
            return {
                "status": "success",
                "listed": True,
                "threat": data.get("threat"),
                "url_status": data.get("url_status"),
                "message": "URL found in URLhaus."
            }

        return {
            "status": "error",
            "message": f"Unexpected URLhaus response: {data.get('query_status')}"
        }

    except requests.RequestException as error:
        return {
            "status": "error",
            "message": str(error)
        }
