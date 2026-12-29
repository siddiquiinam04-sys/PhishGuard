"Transparent evidence aggregation; no arbitrary weighted score."
def _stats(report):
    return report.get("stats", {}) if report.get("status") == "success" else {}
def determine_verdict(vt_results, safe_browsing, urlhaus=None):
    urlhaus = urlhaus or {"status":"not_configured"}
    ur, dr = vt_results.get("url_report", {}), vt_results.get("domain_report", {})
    us, ds = _stats(ur), _stats(dr)
    um, dm = int(us.get("malicious",0) or 0), int(ds.get("malicious",0) or 0)
    ux, dx = int(us.get("suspicious",0) or 0), int(ds.get("suspicious",0) or 0)
    gm = safe_browsing.get("status") == "success" and safe_browsing.get("matched") is True
    hm = urlhaus.get("status") == "success" and urlhaus.get("listed") is True
    reasons=[]
    if gm: reasons.append("Google Safe Browsing returned a threat-list match for the submitted URL.")
    if um: reasons.append(f"VirusTotal exact-URL report: {um} malicious engine detection(s).")
    if dm: reasons.append(f"VirusTotal registered-domain report: {dm} malicious engine detection(s).")
    if ux: reasons.append(f"VirusTotal exact-URL report: {ux} suspicious engine detection(s).")
    if dx: reasons.append(f"VirusTotal registered-domain report: {dx} suspicious engine detection(s).")
    if hm: reasons.append("URLhaus lists the submitted URL in its malware URL database.")
    if gm or um+dm>0 or hm:
        verdict, explanation, level = "High Risk", "At least one threat-intelligence source returned a positive threat signal.", "Positive threat evidence"
    elif ux+dx>0:
        verdict, explanation, level = "Suspicious", "VirusTotal returned suspicious detections, but no malicious or threat-list match was returned.", "Suspicious evidence"
    else:
        core = ur.get("status")=="success" and dr.get("status") in {"success","not_applicable"} and safe_browsing.get("status")=="success"
        optional = urlhaus.get("status") in {"success","not_configured"}
        if core and optional:
            verdict, explanation, level = "Low Observed Risk", "All configured lookups completed without a known match. This does not prove the URL is safe.", "No known match in checked sources"
            reasons.append("No positive threat match was returned by the completed checks.")
        else:
            verdict, explanation, level = "Insufficient Data", "The available sources did not provide enough complete evidence. Check API configuration, quotas, and report availability.", "Incomplete evidence"
            missing=[]
            for name, report, allowed in [("VirusTotal URL",ur,{"success"}),("VirusTotal domain",dr,{"success","not_applicable"}),("Google Safe Browsing",safe_browsing,{"success"}),("URLhaus",urlhaus,{"success","not_configured"})]:
                if report.get("status") not in allowed: missing.append(name)
            reasons.append("Incomplete source evidence: "+(", ".join(missing) or "one or more required checks")+".")
    return {"verdict":verdict,"explanation":explanation,"evidence_level":level,"reasons":reasons,
        "vt_url_malicious":um,"vt_domain_malicious":dm,"vt_url_suspicious":ux,"vt_domain_suspicious":dx,
        "vt_malicious":um+dm,"vt_suspicious":ux+dx,"google_match":gm,"urlhaus_match":hm}
