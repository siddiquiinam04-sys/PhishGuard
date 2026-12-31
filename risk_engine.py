"""Transparent evidence aggregation; no arbitrary weighted score."""


def _stats(report):
    if not isinstance(report, dict) or report.get("status") != "success":
        return {}
    stats = report.get("stats", {})
    return stats if isinstance(stats, dict) else {}


def _count(stats, key):
    try:
        return max(0, int(stats.get(key, 0) or 0))
    except (TypeError, ValueError, OverflowError):
        return 0


def determine_verdict(vt_results, safe_browsing, urlhaus=None):
    vt_results = vt_results if isinstance(vt_results, dict) else {}
    safe_browsing = safe_browsing if isinstance(safe_browsing, dict) else {}
    urlhaus = urlhaus if isinstance(urlhaus, dict) else {"status": "not_configured"}

    url_report = vt_results.get("url_report") or {}
    domain_report = vt_results.get("domain_report") or {}
    url_stats = _stats(url_report)
    domain_stats = _stats(domain_report)

    url_malicious = _count(url_stats, "malicious")
    domain_malicious = _count(domain_stats, "malicious")
    url_suspicious = _count(url_stats, "suspicious")
    domain_suspicious = _count(domain_stats, "suspicious")

    google_match = (
        safe_browsing.get("status") == "success"
        and safe_browsing.get("matched") is True
    )
    urlhaus_match = (
        urlhaus.get("status") == "success"
        and urlhaus.get("listed") is True
    )

    reasons = []
    if google_match:
        reasons.append("Google Safe Browsing returned a threat-list match for the submitted URL.")
    if url_malicious:
        reasons.append(f"VirusTotal exact-URL report: {url_malicious} malicious engine detection(s).")
    if domain_malicious:
        reasons.append(f"VirusTotal registered-domain report: {domain_malicious} malicious engine detection(s).")
    if url_suspicious:
        reasons.append(f"VirusTotal exact-URL report: {url_suspicious} suspicious engine detection(s).")
    if domain_suspicious:
        reasons.append(f"VirusTotal registered-domain report: {domain_suspicious} suspicious engine detection(s).")
    if urlhaus_match:
        reasons.append("URLhaus lists the submitted URL in its malware URL database.")

    required_sources = (
        ("VirusTotal URL", url_report, {"success"}),
        ("VirusTotal domain", domain_report, {"success", "not_applicable"}),
        ("Google Safe Browsing", safe_browsing, {"success"}),
        ("URLhaus", urlhaus, {"success", "not_configured"}),
    )
    missing = []
    for name, report, allowed_statuses in required_sources:
        if not isinstance(report, dict) or report.get("status") not in allowed_statuses:
            missing.append(name)

    if google_match or url_malicious + domain_malicious > 0 or urlhaus_match:
        verdict = "High Risk"
        explanation = "At least one threat-intelligence source returned a positive threat signal."
        evidence_level = "Positive threat evidence"
    elif url_suspicious + domain_suspicious > 0:
        verdict = "Suspicious"
        explanation = "VirusTotal returned suspicious detections, but no malicious or threat-list match was returned."
        evidence_level = "Suspicious evidence"
    else:
        core_complete = (
            url_report.get("status") == "success"
            and domain_report.get("status") in {"success", "not_applicable"}
            and safe_browsing.get("status") == "success"
        )
        urlhaus_complete = urlhaus.get("status") in {"success", "not_configured"}

        if core_complete and urlhaus_complete:
            verdict = "Low Observed Risk"
            explanation = "All configured lookups completed without a known match. This does not prove the URL is safe."
            evidence_level = "No known match in checked sources"
            reasons.append("No positive threat match was returned by the completed checks.")
        else:
            verdict = "Insufficient Data"
            explanation = "The available sources did not provide enough complete evidence. Check API configuration, quotas, and report availability."
            evidence_level = "Incomplete evidence"

    if missing:
        reasons.append("Incomplete source evidence: " + ", ".join(missing) + ".")

    return {
        "verdict": verdict,
        "explanation": explanation,
        "evidence_level": evidence_level,
        "reasons": reasons,
        "vt_url_malicious": url_malicious,
        "vt_domain_malicious": domain_malicious,
        "vt_url_suspicious": url_suspicious,
        "vt_domain_suspicious": domain_suspicious,
        "vt_malicious": url_malicious + domain_malicious,
        "vt_suspicious": url_suspicious + domain_suspicious,
        "google_match": google_match,
        "urlhaus_match": urlhaus_match,
    }
