import json
import pandas as pd
import streamlit as st

from detector import analyze_url
from virustotal import check_url_and_domain
from safe_browsing import check_safe_browsing
from risk_engine import determine_verdict
from database import create_table, save_scan, get_scans, delete_scan
from urlhaus import check_urlhaus

st.set_page_config(page_title="PhishGuard | Threat Intelligence", page_icon="🛡️", layout="wide")
create_table()

st.markdown("""
<style>
.stApp { background: #0b1120; color: #e5e7eb; }
.block-container { padding-top: 1.8rem; }
[data-testid="stMetric"] { background: #151f33; padding: 16px; border-radius: 12px; border: 1px solid #263653; }
</style>
""", unsafe_allow_html=True)

st.sidebar.title("🛡️ PhishGuard")
st.sidebar.caption("Evidence-based URL and domain intelligence")
page = st.sidebar.radio("Navigation", ["Overview", "URL Scanner", "Scan History"])

st.title("🛡️ PhishGuard")
st.caption("URL analysis • Domain reputation • Threat-intelligence evidence")

records = get_scans()
df = pd.DataFrame(records)

def show_source_report(title, report):
    st.markdown(f"**{title}**")
    status = report.get("status", "unknown")
    if status == "success":
        stats = report.get("stats", {})
        if stats:
            cols = st.columns(5)
            for col, key in zip(cols, ["malicious", "suspicious", "harmless", "undetected", "timeout"]):
                col.metric(key.title(), stats.get(key, 0))
            if report.get("last_analysis_date"):
                st.caption(f"Last analysis Unix timestamp: {report['last_analysis_date']}")
        elif "matched" in report:
            if report["matched"]:
                st.error("Threat match returned.")
                for match in report.get("matches", []):
                    st.write(f"- {match.get('threat_type')} / {match.get('platform_type')}")
            else:
                st.success("No match returned by this lookup.")
    else:
        st.warning(f"{status.replace('_', ' ').title()}: {report.get('message', 'No details returned.')}")

if page == "Overview":
    st.subheader("Security overview")
    total = len(records)
    counts = df["verdict"].value_counts().to_dict() if total and "verdict" in df else {}
    cols = st.columns(4)
    cols[0].metric("Total scans", total)
    cols[1].metric("High Risk", counts.get("High Risk", 0))
    cols[2].metric("Suspicious", counts.get("Suspicious", 0))
    cols[3].metric("Insufficient Data", counts.get("Insufficient Data", 0))
    st.divider()
    if total:
        st.subheader("Recent scan activity")
        st.dataframe(df[["id", "url", "registered_domain", "verdict", "scanned_at"]].head(15),
                     use_container_width=True, hide_index=True)
        st.bar_chart(df["verdict"].value_counts())
    else:
        st.info("No scans yet. Open URL Scanner to perform your first analysis.")

elif page == "URL Scanner":
    st.subheader("URL and domain investigation")
    st.warning("Do not open suspicious links in your browser. PhishGuard queries reputation APIs; it does not visit the submitted website.")
    url = st.text_input("Enter a complete URL or hostname", placeholder="https://example.com/login")
    if st.button("Analyze URL", type="primary", use_container_width=True):
        analysis = analyze_url(url)
        if not analysis["valid"]:
            st.error(analysis["error"])
        else:
            with st.spinner("Checking URL and domain threat intelligence..."):
                vt_results = check_url_and_domain(
                    analysis["submitted_url"], analysis["registered_domain"], analysis["is_ip"]
                )
                sb_result = check_safe_browsing(analysis["submitted_url"])
                urlhaus_result = check_urlhaus(analysis["submitted_url"])
                verdict = determine_verdict(vt_results, sb_result, urlhaus_result)
            save_scan(analysis["submitted_url"], analysis, vt_results, sb_result, verdict, urlhaus_result)

            st.divider()
            st.subheader("Investigation summary")
            st.write(f"**Submitted URL:** `{analysis['submitted_url']}`")
            st.write(f"**Hostname:** `{analysis['hostname']}`")
            st.write(f"**Registered domain:** `{analysis['registered_domain']}`")
            st.write(f"**Subdomain:** `{analysis['subdomain'] or '(none)'}`")
            st.write(f"**Scheme:** `{analysis['scheme'].upper()}`")
            st.divider()

            if verdict["verdict"] == "High Risk":
                st.error(f"## {verdict['verdict']}\n\n{verdict['explanation']}")
            elif verdict["verdict"] == "Suspicious":
                st.warning(f"## {verdict['verdict']}\n\n{verdict['explanation']}")
            elif verdict["verdict"] == "Low Observed Risk":
                st.success(f"## {verdict['verdict']}\n\n{verdict['explanation']}")
            else:
                st.info(f"## {verdict['verdict']}\n\n{verdict['explanation']}")

            st.markdown("**Why this verdict?**")
            for reason in verdict["reasons"]:
                st.write(f"- {reason}")

            st.caption(f"Evidence category: {verdict['evidence_level']}. This is not a probability or guarantee.")

            st.divider()
            st.subheader("1. Exact URL reputation — VirusTotal")
            show_source_report("URL report", vt_results["url_report"])

            st.subheader("2. Registered-domain reputation — VirusTotal")
            show_source_report(f"Domain report: {analysis['registered_domain']}", vt_results["domain_report"])

            st.subheader("3. URL threat-list check — Google Safe Browsing")
            show_source_report("Safe Browsing result", sb_result)

            st.divider()
            st.subheader("4. URLhaus malware URL intelligence")
            show_source_report("URLhaus result", urlhaus_result)
            if urlhaus_result.get("status") == "success" and urlhaus_result.get("listed"):
                st.write(f"**Threat:** `{urlhaus_result.get('threat', 'Not supplied')}`")
                st.write(f"**URL status:** `{urlhaus_result.get('url_status', 'Not supplied')}`")

            st.divider()
            st.subheader("5. Local structural observations")
            st.caption("These are explainable URL characteristics, not proof of malicious activity and not weighted into an arbitrary score.")
            for item in analysis["indicators"]:
                st.markdown(f"**{item['name']}**")
                st.write(item["detail"])

            with st.expander("Technical evidence (JSON)"):
                st.json({
                    "url_analysis": analysis,
                    "virustotal": vt_results,
                    "google_safe_browsing": sb_result,
                    "urlhaus": urlhaus_result,
                    "verdict": verdict,
                })

            st.success("Scan and source evidence saved to local SQLite history.")

            st.info(
                "Interpretation: High Risk means a configured source returned a positive threat signal. "
                "Low Observed Risk means the configured checks completed without a known match; it does not mean guaranteed safe. "
                "Insufficient Data means one or more checks were missing, unavailable, or had no report."
            )

elif page == "Scan History":
    st.subheader("Investigation history")
    if not df.empty:
        query = st.text_input("Search URL or domain")
        options = ["All"] + sorted(df["verdict"].dropna().unique().tolist())
        selected = st.selectbox("Filter by verdict", options)
        filtered = df.copy()
        if query:
            mask = (
                filtered["url"].fillna("").str.contains(query, case=False, regex=False)
                | filtered["registered_domain"].fillna("").str.contains(query, case=False, regex=False)
            )
            filtered = filtered[mask]
        if selected != "All":
            filtered = filtered[filtered["verdict"] == selected]
        st.dataframe(
            filtered[["id", "url", "hostname", "registered_domain", "verdict", "scanned_at"]],
            use_container_width=True, hide_index=True
        )
        st.download_button(
            "Download CSV report",
            filtered.drop(columns=["local_indicators", "vt_url_report", "vt_domain_report", "safe_browsing_report", "urlhaus_report"], errors="ignore").to_csv(index=False).encode("utf-8"),
            file_name="phishguard_scan_history.csv",
            mime="text/csv",
        )
        with st.expander("Delete a scan"):
            scan_id = st.selectbox("Scan ID", filtered["id"].tolist())
            confirm = st.checkbox("I understand this permanently deletes the selected scan.")
            if st.button("Delete selected scan"):
                if confirm:
                    delete_scan(int(scan_id))
                    st.success("Scan deleted.")
                    st.rerun()
                else:
                    st.error("Confirm deletion first.")
    else:
        st.info("No scan history available.")

st.sidebar.divider()
st.sidebar.caption("Educational project. Do not use verdicts as the sole basis for security decisions.")
