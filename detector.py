"""URL parsing and explainable structural indicators.

These indicators are supporting context only. They do not independently prove
that a URL is malicious or safe.
"""
import ipaddress
import re
from urllib.parse import urlsplit, urlunsplit

try:
    import tldextract
    # Use the bundled Public Suffix List snapshot; avoid a network fetch during scans.
    _EXTRACT = tldextract.TLDExtract(suffix_list_urls=())
except ImportError:  # Allows basic operation before dependencies are installed.
    _EXTRACT = None

_MULTI_LABEL_SUFFIXES = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au",
    "org.au", "co.in", "firm.in", "net.in", "org.in", "gen.in",
    "com.br", "com.cn", "com.sg", "co.jp", "co.nz",
}


def _domain_parts(hostname):
    if _EXTRACT is not None:
        extracted = _EXTRACT(hostname)
        domain = extracted.top_domain_under_public_suffix or hostname
        return domain, extracted.subdomain, extracted.suffix
    labels = hostname.split(".")
    suffix = ".".join(labels[-2:]) if len(labels) >= 2 and ".".join(labels[-2:]) in _MULTI_LABEL_SUFFIXES else (labels[-1] if len(labels) >= 2 else "")
    suffix_count = len(suffix.split(".")) if suffix else 0
    domain_count = 1 if suffix_count else len(labels)
    if suffix_count and len(labels) > suffix_count:
        domain = ".".join(labels[-(suffix_count + 1):])
        subdomain = ".".join(labels[:-(suffix_count + 1)])
    else:
        domain, subdomain = hostname, ""
    return domain, subdomain, suffix


SUSPICIOUS_TERMS = {
    "account", "banking", "confirm", "login", "password",
    "secure", "signin", "verify", "wallet",
}


def analyze_url(raw_url: str) -> dict:
    """Validate a submitted HTTP(S) URL and extract URL/domain components."""
    if not isinstance(raw_url, str) or not raw_url.strip():
        return {"valid": False, "error": "Please enter a URL."}

    candidate = raw_url.strip()
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", candidate):
        candidate = "https://" + candidate

    try:
        parsed = urlsplit(candidate)
        scheme = parsed.scheme.lower()
        if scheme not in {"http", "https"}:
            raise ValueError("Only HTTP and HTTPS URLs are supported.")
        if not parsed.hostname:
            raise ValueError("The URL must contain a hostname.")
        if parsed.username is not None or parsed.password is not None:
            raise ValueError("Do not submit URLs containing embedded usernames or passwords.")
        # Accessing .port validates malformed/out-of-range ports.
        port = parsed.port
        hostname = parsed.hostname.rstrip(".").lower()
        if not hostname:
            raise ValueError("The hostname is empty.")

        try:
            ipaddress.ip_address(hostname)
            is_ip = True
        except ValueError:
            is_ip = False
            try:
                ascii_hostname = hostname.encode("idna").decode("ascii")
            except UnicodeError as exc:
                raise ValueError("The hostname contains invalid international characters.") from exc
            if len(ascii_hostname) > 253:
                raise ValueError("The hostname is too long.")
            labels = ascii_hostname.split(".")
            if any(
                not label or len(label) > 63
                or not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?", label)
                for label in labels
            ):
                raise ValueError("The hostname format is invalid.")
            hostname = ascii_hostname

        # Keep the submitted URL for reputation lookups, but remove surrounding whitespace.
        normalized_url = urlunsplit((
            scheme, parsed.netloc, parsed.path or "/", parsed.query, parsed.fragment
        ))
        if is_ip:
            registered_domain = hostname
            subdomain = ""
            suffix = ""
        else:
            registered_domain, subdomain, suffix = _domain_parts(hostname)

        indicators = []
        if scheme != "https":
            indicators.append({
                "name": "Unencrypted HTTP scheme",
                "detail": "The URL uses HTTP rather than HTTPS. This is a transport-security weakness, not proof of phishing."
            })
        if is_ip:
            indicators.append({
                "name": "IP address used as host",
                "detail": "The URL uses an IP address instead of a registered domain. This can be legitimate, but deserves context."
            })
        if parsed.username or parsed.password or "@" in parsed.netloc:
            indicators.append({
                "name": "User information in URL authority",
                "detail": "The authority contains user-info syntax, which can be used to make a URL visually misleading."
            })
        if "xn--" in hostname:
            indicators.append({
                "name": "Punycode hostname",
                "detail": "The hostname contains an IDN punycode label. This is not automatically malicious."
            })
        if len(normalized_url) > 200:
            indicators.append({
                "name": "Unusually long URL",
                "detail": "The URL is longer than 200 characters. Length alone does not establish maliciousness."
            })

        lower_parts = " ".join([hostname, parsed.path, parsed.query]).lower()
        found_terms = sorted(term for term in SUSPICIOUS_TERMS if term in lower_parts)
        if found_terms:
            indicators.append({
                "name": "Potentially sensitive words in URL",
                "detail": "Found: " + ", ".join(found_terms) + ". These words are common on legitimate sites too."
            })

        if not indicators:
            indicators.append({
                "name": "No structural warning indicators",
                "detail": "No indicators from this limited local checklist were found. This is not a safety verdict."
            })

        return {
            "valid": True,
            "submitted_url": normalized_url,
            "scheme": scheme,
            "hostname": hostname,
            "registered_domain": registered_domain,
            "subdomain": subdomain,
            "public_suffix": suffix,
            "port": port,
            "is_ip": is_ip,
            "path": parsed.path or "/",
            "indicators": indicators,
        }
    except ValueError as exc:
        return {"valid": False, "error": str(exc)}
