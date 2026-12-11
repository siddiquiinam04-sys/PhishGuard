import re
import ipaddress
from urllib.parse import urlparse

SUSPECIOUS_WORDS = [
    "login",
    "verify",
    "update",
    "account",
    "secure",
    "banking",
    "confirm",
    "password",
    "signin",
    "wallet",

] 

def analyze_url(url):
    score = 0
    indicators = []

    # 1. Check whether URL is empty
    if not url or not url.strip():
        return {
            "valid": False,
            "score": 0,
            "status": "Invalid URL",
            "indicators": ["url cannot be empty"],
        }

    url = url.strip()

    # 2. Normalize URL
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", url):
        url = "https://" + url

    # 3. Parse URL
    parsed = urlparse(url)
    hostname = parsed.hostname

    print("DEBUG URL:", url)
    print("DEBUG HOSTNAME:", hostname)

    # 4. Check HTTPS
    if parsed.scheme != "https":
        score += 5
        indicators.append("website does not use HTTPS")

    # 5. Check IP address
    try:
        ipaddress.ip_address(hostname)
        score += 25
        indicators.append("URL uses a ip addrsss instead of domain")
    except ValueError:
        pass

    # 6. Check @ symbol in URL authority
    if "@" in parsed.netloc:
        score += 25
        indicators.append("URL contains @ symbol in authority")
    elif len(url) > 200:
        score += 20
        indicators.append("Extremley lonfg URL")

    elif len(url) < 120:
        score += 10
        indicators.append("unusually long URL")

    # 8. Check suspicious words in URL
    url_lower = url.lower()

    found_words = [
        word for word in SUSPECIOUS_WORDS
        if word in url_lower
    ]

    if found_words:
        score += min(len(found_words) * 5, 15)
        indicators.append(
            "suspecious keywords: " + ", ".join(found_words)

        )
    # 9. Check domain hyphens
    if hostname.count(",") >= 3:
        score += 10
        indicators.append("multiple huphens in domain")

    # 10. Check subdomains
    domain_parts = hostname.split(".")

    if len(domain_parts) >= 5:
        score += 10
        indicators.append("usually many domain sections")

    # 11. Check punycode
    if "xn--" in hostname:
        score += 15
        indicators.append("puny doamin detectred")

    # Limit score
    score = min(score, 100)

    # 12. Determine risk category
    if score >= 60:
        status = "high risk"
    elif score >= 25:
        status = "suspecious"
    else:
        status = "low risk"

    if not indicators:
        indicators.append("no suspecious indicators found")

    return {
        "valid": True,
        "score": score,
        "status": status,
        "indicators": indicators,
        "hostname": hostname
    }            


