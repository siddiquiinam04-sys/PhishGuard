from risk_engine import determine_verdict


def complete_vt(url_stats=None, domain_stats=None):
    return {
        "url_report": {"status": "success", "stats": url_stats or {"malicious": 0, "suspicious": 0}},
        "domain_report": {"status": "success", "stats": domain_stats or {"malicious": 0, "suspicious": 0}},
    }


def clean_sb():
    return {"status": "success", "matched": False}


def test_safe_browsing_match_is_threat_detected():
    result = determine_verdict(complete_vt(), {"status": "success", "matched": True})
    assert result["verdict"] == "Threat Detected"


def test_one_virustotal_url_detection_is_a_signal_not_confirmed_threat():
    vt = complete_vt(url_stats={"malicious": 1, "suspicious": 0})
    result = determine_verdict(vt, clean_sb())
    assert result["verdict"] == "Suspicious"
    assert "URL report" in result["url_findings"][0]
    assert result["domain_findings"] == []


def test_domain_detection_is_attributed_to_domain_not_exact_url():
    vt = complete_vt(domain_stats={"malicious": 3, "suspicious": 0})
    result = determine_verdict(vt, clean_sb())
    assert result["verdict"] == "Suspicious"
    assert result["url_findings"] == []
    assert "registered-domain report" in result["domain_findings"][0]


def test_suspicious_virustotal_detection_is_suspicious():
    vt = complete_vt(url_stats={"malicious": 0, "suspicious": 2})
    assert determine_verdict(vt, clean_sb())["verdict"] == "Suspicious"


def test_complete_negative_checks_return_no_threat_detected():
    assert determine_verdict(complete_vt(), clean_sb())["verdict"] == "No Threat Detected"


def test_ip_domain_not_applicable_can_still_be_complete():
    vt = {
        "url_report": {"status": "success", "stats": {"malicious": 0, "suspicious": 0}},
        "domain_report": {"status": "not_applicable"},
    }
    assert determine_verdict(vt, clean_sb())["verdict"] == "No Threat Detected"


def test_missing_sources_are_inconclusive_not_clean():
    vt = {
        "url_report": {"status": "not_found"},
        "domain_report": {"status": "not_found"},
    }
    sb = {"status": "not_configured"}
    assert determine_verdict(vt, sb)["verdict"] == "Inconclusive"


def test_success_response_with_missing_stats_is_inconclusive():
    vt = {
        "url_report": {"status": "success", "stats": {"malicious": 0}},
        "domain_report": {"status": "success", "stats": {"malicious": 0, "suspicious": 0}},
    }
    assert determine_verdict(vt, clean_sb())["verdict"] == "Inconclusive"
