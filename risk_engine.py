"""Conservative, evidence-based aggregation of URL and domain reputation."""


def _validated_stats(report):
    """Return malicious/suspicious counts, or None when evidence is incomplete."""
    if report.get("status") != "success":
        return None

    stats = report.get("stats")
    if not isinstance(stats, dict):
        return None

    counts = {}
    for key in ("malicious", "suspicious"):
        value = stats.get(key)
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            return None
        counts[key] = value
    return counts


def determine_verdict(vt_results: dict, safe_browsing: dict) -> dict:
    """Assess evidence without treating a single vendor detection as proof."""
    url_report = vt_results.get("url_report", {})
    domain_report = vt_results.get("domain_report", {})
    url_stats = _validated_stats(url_report)
    domain_stats = _validated_stats(domain_report)

    sb_complete = (
        safe_browsing.get("status") == "success"
        and isinstance(safe_browsing.get("matched"), bool)
    )
    google_match = sb_complete and safe_browsing["matched"]

    reasons = []
    url_findings = []
    domain_findings = []

    if google_match:
        reasons.append(
            "Google Safe Browsing returned a threat-list match for the submitted URL."
        )

    if url_stats is not None:
        if url_stats["malicious"]:
            url_findings.append(
                f"VirusTotal URL report: {url_stats['malicious']} malicious detection(s)."
            )
        if url_stats["suspicious"]:
            url_findings.append(
                f"VirusTotal URL report: {url_stats['suspicious']} suspicious detection(s)."
            )

    if domain_stats is not None:
        if domain_stats["malicious"]:
            domain_findings.append(
                f"VirusTotal registered-domain report: {domain_stats['malicious']} malicious detection(s)."
            )
        if domain_stats["suspicious"]:
            domain_findings.append(
                f"VirusTotal registered-domain report: {domain_stats['suspicious']} suspicious detection(s)."
            )

    reasons.extend(url_findings)
    reasons.extend(domain_findings)

    url_positive = bool(url_findings)
    domain_positive = bool(domain_findings)

    if google_match:
        verdict = "Threat Detected"
        explanation = (
            "Google Safe Browsing matched the submitted URL against a threat list. "
            "Review the listed threat details and avoid visiting the URL."
        )
        evidence_level = "URL threat-list match"
    elif url_positive or domain_positive:
        verdict = "Suspicious"
        scopes = []
        if url_positive:
            scopes.append("the exact URL")
        if domain_positive:
            scopes.append("the registered domain")
        explanation = (
            "VirusTotal returned one or more positive reputation signals for "
            + " and ".join(scopes)
            + ". These are third-party detections, not a calibrated probability or independent proof."
        )
        evidence_level = "Third-party reputation signal"
    else:
        domain_is_applicable = domain_report.get("status") == "not_applicable"
        complete = (
            url_stats is not None
            and (domain_stats is not None or domain_is_applicable)
            and sb_complete
        )
        if complete:
            verdict = "No Threat Detected"
            explanation = (
                "All configured checks returned usable results without a known threat match. "
                "This does not prove the URL is safe or rule out new or undetected threats."
            )
            evidence_level = "Completed checks; no known match"
        else:
            verdict = "Inconclusive"
            explanation = (
                "The available sources did not provide enough complete evidence to assess this URL. "
                "A missing report or unavailable source is not a clean result."
            )
            evidence_level = "Incomplete evidence"
            reasons.append(
                "At least one required lookup was unavailable, incomplete, or had no usable report."
            )

    if not reasons:
        reasons.append("No positive threat signal was returned by the completed checks.")

    return {
        "verdict": verdict,
        "explanation": explanation,
        "evidence_level": evidence_level,
        "reasons": reasons,
        "url_findings": url_findings,
        "domain_findings": domain_findings,
        "url_malicious": url_stats["malicious"] if url_stats else None,
        "url_suspicious": url_stats["suspicious"] if url_stats else None,
        "domain_malicious": domain_stats["malicious"] if domain_stats else None,
        "domain_suspicious": domain_stats["suspicious"] if domain_stats else None,
    }
