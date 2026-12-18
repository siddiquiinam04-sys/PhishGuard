from risk_engine import determine_verdict


def test_positive_safe_browsing_match_is_high():
    vt = {"url_report": {"status": "success", "stats": {}},
          "domain_report": {"status": "success", "stats": {}}}
    sb = {"status": "success", "matched": True}
    assert determine_verdict(vt, sb)["verdict"] == "High Risk"


def test_virus_total_malicious_is_high():
    vt = {"url_report": {"status": "success", "stats": {"malicious": 1}},
          "domain_report": {"status": "success", "stats": {}}}
    sb = {"status": "success", "matched": False}
    assert determine_verdict(vt, sb)["verdict"] == "High Risk"


def test_suspicious_detection_is_suspicious():
    vt = {"url_report": {"status": "success", "stats": {"suspicious": 2}},
          "domain_report": {"status": "success", "stats": {}}}
    sb = {"status": "success", "matched": False}
    assert determine_verdict(vt, sb)["verdict"] == "Suspicious"


def test_missing_sources_do_not_mean_low_risk():
    vt = {"url_report": {"status": "not_found"},
          "domain_report": {"status": "not_found"}}
    sb = {"status": "not_configured"}
    assert determine_verdict(vt, sb)["verdict"] == "Insufficient Data"


def test_complete_negative_checks_are_low_observed_risk():
    vt = {"url_report": {"status": "success", "stats": {"malicious": 0, "suspicious": 0}},
          "domain_report": {"status": "success", "stats": {"malicious": 0, "suspicious": 0}}}
    sb = {"status": "success", "matched": False}
    assert determine_verdict(vt, sb)["verdict"] == "Low Observed Risk"
