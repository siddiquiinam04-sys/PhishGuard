
import streamlit as st
import pandas as pd

from virustotal import check_url
from detector import analyze_url
from database import create_table, save_scan, get_scans, delete_scan


# ==================================================
# 1. INITIALIZATION
# ==================================================

st.set_page_config(
    page_title="PhishGuard | URL Security",
    page_icon="🛡️",
    layout="wide"
)

create_table()


# ==================================================
# 2. CUSTOM STYLING
# ==================================================

st.markdown("""
<style>
.stApp {
    background: #0b1120;
    color: #e5e7eb;
}

.block-container {
    padding-top: 2rem;
}

[data-testid="stMetric"] {
    background: #151f33;
    padding: 18px;
    border-radius: 12px;
    border: 1px solid #263653;
}

div.stButton > button {
    background: #087eeb;
    color: white;
    border-radius: 8px;
    border: none;
    height: 45px;
    font-weight: bold;
}
</style>
""", unsafe_allow_html=True)


# ==================================================
# 3. SIDEBAR NAVIGATION
# ==================================================

st.sidebar.title("🛡️ PhishGuard")
st.sidebar.caption("URL Threat Detection System")

page = st.sidebar.radio(
    "Navigation",
    ["Overview", "URL Scanner", "Scan History"]
)


# ==================================================
# 4. DASHBOARD HEADER
# ==================================================

st.title("🛡️ PhishGuard Security Dashboard")

st.caption(
    "Rule-based phishing detection with VirusTotal threat intelligence"
)


# ==================================================
# 5. DATABASE RECORDS
# ==================================================

records = get_scans(include_virustotal=True)

df = pd.DataFrame(
    records,
    columns=[
        "ID",
        "URL",
        "Score",
        "Status",
        "Scanned At",
        "VT Malicious",
        "VT Suspicious",
        "VT Harmless",
        "VT Undetected"
    ]
)


# ==================================================
# 6. SECURITY STATISTICS
# ==================================================

total = len(records)

low_risk = sum(
    record[3] == "Low Risk"
    for record in records
)

suspicious = sum(
    record[3] == "Suspicious"
    for record in records
)

high_risk = sum(
    record[3] == "High Risk"
    for record in records
)


# ==================================================
# PAGE 1: OVERVIEW
# ==================================================

if page == "Overview":

    st.subheader("📊 Security Overview")

    col1, col2, col3, col4 = st.columns(4)

    col1.metric("Total Scans", total)
    col2.metric("Low Risk", low_risk)
    col3.metric("Suspicious", suspicious)
    col4.metric("High Risk", high_risk)

    st.divider()

    st.subheader("Security Analytics")

    if not df.empty:

        chart_data = df["Status"].value_counts().reindex(
            ["Low Risk", "Suspicious", "High Risk"],
            fill_value=0
        )

        st.bar_chart(chart_data)

        st.subheader("Recent Scan Activity")

        st.dataframe(
            df[
                ["URL", "Score", "Status", "Scanned At"]
            ].head(10),
            use_container_width=True,
            hide_index=True
        )

    else:

        st.info(
            "No scans available. Open URL Scanner to begin."
        )


# ==================================================
# PAGE 2: URL SCANNER
# ==================================================

elif page == "URL Scanner":

    st.subheader("🔍 Website Security Scanner")

    url = st.text_input(
        "Enter URL to analyze",
        placeholder="https://example.com"
    )

    if st.button("🔍 Analyze URL"):

        if not url.strip():

            st.warning("Please enter a URL.")

        else:

            # LOCAL DETECTION
            result = analyze_url(url)

            if result["valid"]:

                st.success("Local URL analysis completed!")

                st.divider()

                st.subheader("🛡️ Local Detection Results")

                col1, col2 = st.columns(2)

                col1.metric(
                    "Risk Score",
                    f'{result["score"]}/100'
                )

                col2.metric(
                    "Risk Classification",
                    result["status"]
                )

                st.progress(result["score"] / 100)

                st.subheader("Detection Indicators")

                for item in result["indicators"]:
                    st.write("⚠️", item)

                st.divider()

                # VIRUSTOTAL LOOKUP
                st.subheader("🌐 VirusTotal Intelligence")

                vt_url = url.strip()

                if not vt_url.lower().startswith(
                    ("http://", "https://")
                ):
                    vt_url = "https://" + vt_url

                with st.spinner(
                    "Checking existing VirusTotal report..."
                ):

                    vt_result = check_url(vt_url)

                # SAVE BOTH RESULTS TO DATABASE
                save_scan(
                    vt_url,
                    result["score"],
                    result["status"],
                    vt_result
                )

                st.success("Scan saved to database!")

                if vt_result["success"]:

                    st.success(
                        "VirusTotal report retrieved successfully!"
                    )

                    col1, col2, col3, col4 = st.columns(4)

                    col1.metric(
                        "Malicious",
                        vt_result["malicious"]
                    )

                    col2.metric(
                        "Suspicious",
                        vt_result["suspicious"]
                    )

                    col3.metric(
                        "Harmless",
                        vt_result["harmless"]
                    )

                    col4.metric(
                        "Undetected",
                        vt_result["undetected"]
                    )

                    st.caption(
                        f'Total engine results: {vt_result["total"]}'
                    )

                    if vt_result["malicious"] > 0:

                        st.error(
                            "VirusTotal reports malicious detections. "
                            "Treat this URL as potentially dangerous."
                        )

                    elif vt_result["suspicious"] > 0:

                        st.warning(
                            "VirusTotal reports suspicious detections."
                        )

                    else:

                        st.info(
                            "No malicious or suspicious detections "
                            "were reported in this lookup."
                        )

                else:

                    st.warning(
                        "VirusTotal lookup unavailable: "
                        + vt_result["error"]
                    )

                    st.caption(
                        "Local detection results were saved. "
                        "VirusTotal results are unavailable for this scan."
                    )

                st.divider()

                st.caption(
                    "PhishGuard combines local heuristic analysis "
                    "with existing VirusTotal reports. "
                    "Neither result guarantees that a URL is safe."
                )

            else:

                st.error(
                    "Invalid URL: " + result["indicators"][0]
                )


# ==================================================
# PAGE 3: SCAN HISTORY
# ==================================================

elif page == "Scan History":

    st.subheader("📋 Scan History")

    st.caption(
        "Review local detection and VirusTotal intelligence results."
    )

    if not df.empty:

        # SEARCH
        search_url = st.text_input(
            "🔍 Search URL",
            placeholder="Search website or domain..."
        )

        # RISK FILTER
        risk_filter = st.selectbox(
            "Filter by Risk Level",
            [
                "All",
                "Low Risk",
                "Suspicious",
                "High Risk"
            ]
        )

        filtered_df = df.copy()

        if search_url:

            filtered_df = filtered_df[
                filtered_df["URL"].str.contains(
                    search_url,
                    case=False,
                    na=False,
                    regex=False
                )
            ]

        if risk_filter != "All":

            filtered_df = filtered_df[
                filtered_df["Status"] == risk_filter
            ]

        st.divider()

        st.metric(
            "Matching Scans",
            len(filtered_df)
        )

        if not filtered_df.empty:

            # COLOR-CODED RISK STATUS
            def color_risk(value):

                if value == "Low Risk":

                    return (
                        "background-color: #14532d;"
                        "color: #bbf7d0;"
                    )

                elif value == "Suspicious":

                    return (
                        "background-color: #78350f;"
                        "color: #fef3c7;"
                    )

                elif value == "High Risk":

                    return (
                        "background-color: #7f1d1d;"
                        "color: #fecaca;"
                    )

                return ""

            styled_df = filtered_df.style.map(
                color_risk,
                subset=["Status"]
            )

            st.dataframe(
                styled_df,
                use_container_width=True,
                hide_index=True
            )

            # CSV DOWNLOAD
            csv_data = filtered_df.to_csv(
                index=False
            ).encode("utf-8")

            st.download_button(
                label="📥 Download Complete Scan Report",
                data=csv_data,
                file_name="phishguard_report.csv",
                mime="text/csv"
            )

            st.divider()

            # DELETE SCAN
            st.subheader("🗑️ Delete Scan")

            scan_ids = filtered_df["ID"].tolist()

            selected_id = st.selectbox(
                "Select Scan ID to delete",
                scan_ids
            )

            confirm_delete = st.checkbox(
                "I confirm permanent deletion of this scan."
            )

            if st.button("Delete Selected Scan"):

                if confirm_delete:

                    deleted = delete_scan(selected_id)

                    if deleted:

                        st.success(
                            "Scan deleted successfully!"
                        )

                        st.rerun()

                    else:

                        st.error(
                            "Scan could not be deleted."
                        )

                else:

                    st.warning(
                        "Please confirm before deleting."
                    )

        else:

            st.warning(
                "No scans match your search or filter."
            )

    else:

        st.info("No scan history available.")


# ==================================================
# END OF PHISHGUARD APPLICATION
# ==================================================
