
import re
import ipaddress
from urllib.parse import urlparse

SUSPICIOUS_WORDS = [
    "login",
    "verify",
    "update",
    "account",
    "secure",
    "banking",
    "confirm",
    "password",
    "signin",
    "wallet"
]


def analyze_url(url):

    score = 0
    indicators = []

    # 1. Empty URL validation
    if not isinstance(url, str) or not url.strip():
        return {
            "valid": False,
            "score": 0,
            "status": "Invalid URL",
            "indicators": ["URL cannot be empty"],
            "hostname": ""
        }

    url = url.strip()

    # 2. Normalize URL
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", url):
        url = "https://" + url

    # 3. Parse URL
    try:
        parsed = urlparse(url)
        hostname = parsed.hostname

        if not hostname or parsed.scheme not in ["http", "https"]:
            raise ValueError()

        # Validate port
        _ = parsed.port

    except ValueError:
        return {
            "valid": False,
            "score": 0,
            "status": "Invalid URL",
            "indicators": ["Invalid URL or hostname"],
            "hostname": ""
        }

    # 4. Validate hostname
    is_ip = False

    try:
        ipaddress.ip_address(hostname)
        is_ip = True
    except ValueError:
        try:
            hostname.encode("idna")
        except UnicodeError:
            return {
                "valid": False,
                "score": 0,
                "status": "Invalid URL",
                "indicators": ["Invalid hostname"],
                "hostname": hostname
            }

        if (
            len(hostname) > 253
            or not re.fullmatch(
                r"(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)(?:\.(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?))*",
                hostname
            )
        ):
            return {
                "valid": False,
                "score": 0,
                "status": "Invalid URL",
                "indicators": ["Invalid hostname format"],
                "hostname": hostname
            }

    # 5. HTTPS check
    if parsed.scheme.lower() != "https":
        score += 15
        indicators.append("Website does not use HTTPS")

    # 6. IP address check
    if is_ip:
        score += 30
        indicators.append("URL uses an IP address instead of a domain")

    # 7. @ symbol check
    if "@" in parsed.netloc:
        score += 25
        indicators.append("URL contains @ symbol in authority")

    # 8. URL length check
    if len(url) > 200:
        score += 10
        indicators.append("Extremely long URL")

    # 9. Suspicious keywords
    url_lower = url.lower()

    found_words = [
        word for word in SUSPICIOUS_WORDS
        if word in url_lower
    ]

    if found_words:
        score += min(len(found_words) * 5, 15)
        indicators.append(
            "Suspicious keywords: " + ", ".join(found_words)
        )

    # 10. Domain hyphens
    if not is_ip and hostname.count("-") >= 2:
        score += 10
        indicators.append("Multiple hyphens in domain")

    # 11. Multiple subdomains
    if not is_ip and len(hostname.split(".")) >= 4:
        score += 10
        indicators.append("Multiple subdomains detected")

    # 12. Punycode check
    if "xn--" in hostname.lower():
        score += 20
        indicators.append("Punycode domain detected")

    # 13. Limit score
    score = min(score, 100)

    # 14. Risk classification
    if score >= 70:
        status = "High Risk"
    elif score >= 25:
        status = "Suspicious"
    else:
        status = "Low Risk"

    if not indicators:
        indicators.append("No suspicious indicators found")

    return {
        "valid": True,
        "score": score,
        "status": status,
        "indicators": indicators,
        "hostname": hostname
    }
