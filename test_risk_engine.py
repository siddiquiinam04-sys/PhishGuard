from risk_engine import determine_verdict
def vt(url=None, domain=None):
    return {"url_report":{"status":"success","stats":url or {}}, "domain_report":{"status":"success","stats":domain or {}}}
def test_positive_safe_browsing_match_is_high():
    assert determine_verdict(vt(),{"status":"success","matched":True})["verdict"]=="High Risk"
def test_urlhaus_positive_match_is_high():
    r=determine_verdict(vt(),{"status":"success","matched":False},{"status":"success","listed":True})
    assert r["verdict"]=="High Risk" and r["urlhaus_match"]
def test_url_and_domain_malicious_signals_are_separate():
    r=determine_verdict(vt({"malicious":2},{"malicious":1}),{"status":"success","matched":False})
    assert r["vt_url_malicious"]==2 and r["vt_domain_malicious"]==1
def test_suspicious_detection_is_suspicious():
    assert determine_verdict(vt({"suspicious":2}),{"status":"success","matched":False})["verdict"]=="Suspicious"
def test_missing_sources_do_not_mean_low_risk():
    r=determine_verdict({"url_report":{"status":"not_found"},"domain_report":{"status":"not_found"}},{"status":"not_configured"})
    assert r["verdict"]=="Insufficient Data"
def test_complete_negative_checks_are_low_observed_risk():
    assert determine_verdict(vt(),{"status":"success","matched":False})["verdict"]=="Low Observed Risk"
def test_failed_configured_urlhaus_blocks_low_verdict():
    assert determine_verdict(vt(),{"status":"success","matched":False},{"status":"error"})["verdict"]=="Insufficient Data"
def test_ip_domain_not_applicable():
    v={"url_report":{"status":"success","stats":{}},"domain_report":{"status":"not_applicable"}}
    assert determine_verdict(v,{"status":"success","matched":False})["verdict"]=="Low Observed Risk"
