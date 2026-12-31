from risk_engine import determine_verdict


def vt(url=None, domain=None):
    return {
        "url_report": {"status": "success", "stats": url or {}},
        "domain_report": {"status": "success", "stats": domain or {}},
    }


def test_positive_safe_browsing_match_is_high():
    result = determine_verdict(vt(), {"status": "success", "matched": True})
    assert result["verdict"] == "High Risk"


def test_urlhaus_positive_match_is_high():
    result = determine_verdict(vt(), {"status": "success", "matched": False}, {"status": "success", "listed": True})
    assert result["verdict"] == "High Risk"
    assert result["urlhaus_match"] is True


def test_url_and_domain_malicious_signals_are_separate():
    result = determine_verdict(vt({"malicious": 2}, {"malicious": 1}), {"status": "success", "matched": False})
    assert result["vt_url_malicious"] == 2
    assert result["vt_domain_malicious"] == 1


def test_suspicious_detection_is_suspicious():
    result = determine_verdict(vt({"suspicious": 2}), {"status": "success", "matched": False})
    assert result["verdict"] == "Suspicious"


def test_suspicious_verdict_discloses_unavailable_sources():
    result = determine_verdict(vt({"suspicious": 2}), {"status": "error"}, {"status": "rate_limited"})
    assert result["verdict"] == "Suspicious"
    evidence = " ".join(result["reasons"])
    assert "Google Safe Browsing" in evidence
    assert "URLhaus" in evidence


def test_high_risk_verdict_also_discloses_incomplete_sources():
    result = determine_verdict(vt({"malicious": 1}), {"status": "error"}, {"status": "not_configured"})
    assert result["verdict"] == "High Risk"
    assert any("Google Safe Browsing" in reason for reason in result["reasons"])


def test_malformed_virus_total_counts_do_not_crash():
    result = determine_verdict(vt({"malicious": "not-a-number", "suspicious": None}), {"status": "success", "matched": False})
    assert result["verdict"] == "Low Observed Risk"
    assert result["vt_malicious"] == 0
    assert result["vt_suspicious"] == 0


def test_missing_sources_do_not_mean_low_risk():
    result = determine_verdict({"url_report": {"status": "not_found"}, "domain_report": {"status": "not_found"}}, {"status": "not_configured"})
    assert result["verdict"] == "Insufficient Data"


def test_complete_negative_checks_are_low_observed_risk():
    result = determine_verdict(vt(), {"status": "success", "matched": False})
    assert result["verdict"] == "Low Observed Risk"


def test_failed_configured_urlhaus_blocks_low_verdict():
    result = determine_verdict(vt(), {"status": "success", "matched": False}, {"status": "error"})
    assert result["verdict"] == "Insufficient Data"


def test_ip_domain_not_applicable():
    results = {"url_report": {"status": "success", "stats": {}}, "domain_report": {"status": "not_applicable"}}
    result = determine_verdict(results, {"status": "success", "matched": False})
    assert result["verdict"] == "Low Observed Risk"
