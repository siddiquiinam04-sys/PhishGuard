"""Evidence-based verdict aggregation. No arbitrary weighted score is used."""


def _stats(report):
    return report.get("stats", {}) if report.get("status") == "success" else {}


def determine_verdict(vt_results: dict, safe_browsing: dict) -> dict:
    url_report = vt_results.get("url_report", {})
    domain_report = vt_results.get("domain_report", {})
    url_stats = _stats(url_report)
    domain_stats = _stats(domain_report)
    reasons = []

    vt_malicious = url_stats.get("malicious", 0) + domain_stats.get("malicious", 0)
    vt_suspicious = url_stats.get("suspicious", 0) + domain_stats.get("suspicious", 0)
    google_match = (
        safe_browsing.get("status") == "success"
        and safe_browsing.get("matched") is True
    )

    if google_match:
        reasons.append("Google Safe Browsing returned a threat-list match for the submitted URL.")
    if vt_malicious:
        reasons.append(
            f"VirusTotal reported {vt_malicious} malicious engine detection(s) across available URL/domain reports."
        )
    if vt_suspicious:
        reasons.append(
            f"VirusTotal reported {vt_suspicious} suspicious engine detection(s) across available URL/domain reports."
        )

    if google_match or vt_malicious > 0:
        verdict = "High Risk"
        explanation = "At least one threat-intelligence source returned a positive malicious/threat match."
        evidence_level = "Positive threat evidence"
    elif vt_suspicious > 0:
        verdict = "Suspicious"
        explanation = "VirusTotal returned suspicious detections, but no positive Google Safe Browsing or VirusTotal malicious match was found."
        evidence_level = "Suspicious evidence"
    else:
        # A negative result is only meaningful if all configured sources returned
        # a successful answer and both VT objects were found.
        complete = (
            url_report.get("status") == "success"
            and domain_report.get("status") in {"success", "not_applicable"}
            and safe_browsing.get("status") == "success"
        )
        if complete:
            verdict = "Low Observed Risk"
            explanation = (
                "The configured lookups completed and returned no known threat matches. "
                "This does not prove the URL is safe or rule out new/undetected threats."
            )
            evidence_level = "No known match in checked sources"
        else:
            verdict = "Insufficient Data"
            explanation = (
                "The available sources did not provide enough complete evidence for a low-risk verdict. "
                "Check API configuration, quotas, and whether reports exist."
            )
            evidence_level = "Incomplete evidence"
            reasons.append("At least one required intelligence lookup was missing, unavailable, or had no existing report.")

    if not reasons:
        reasons.append("No positive threat match was returned by the available completed checks.")

    return {
        "verdict": verdict,
        "explanation": explanation,
        "evidence_level": evidence_level,
        "reasons": reasons,
        "vt_malicious": vt_malicious,
        "vt_suspicious": vt_suspicious,
    }
