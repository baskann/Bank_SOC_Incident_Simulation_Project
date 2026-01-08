"""
log viewer page - siem-like log search and analysis
"""
import streamlit as st
import sys
import os
import json
from datetime import datetime, timedelta

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from database.db import get_logs, get_log_count, init_db

init_db()

st.set_page_config(page_title="Log Viewer", page_icon="📋", layout="wide")

st.title("📋 Log Viewer")
st.caption("SIEM-like log search and analysis")

# sidebar filters
st.sidebar.subheader("Filters")

log_type = st.sidebar.selectbox(
    "Log Type",
    options=["All", "ATM", "API", "IAM"],
    index=0
)
log_type_filter = None if log_type == "All" else log_type.lower()

# time range
time_range = st.sidebar.selectbox(
    "Time Range",
    options=["Last 1 hour", "Last 6 hours", "Last 24 hours", "Last 7 days", "All time"],
    index=2
)

# calculate time filter
time_map = {
    "Last 1 hour": 1,
    "Last 6 hours": 6,
    "Last 24 hours": 24,
    "Last 7 days": 168,
    "All time": None,
}
hours_back = time_map.get(time_range)
start_time = None
if hours_back:
    start_time = (datetime.now() - timedelta(hours=hours_back)).isoformat()

# severity filter
severity_filter = st.sidebar.multiselect(
    "Severity",
    options=["debug", "info", "warning", "error", "critical"],
    default=["info", "warning", "error", "critical"]
)

# search
search_term = st.sidebar.text_input("Search in logs", "")

# pagination
limit = st.sidebar.slider("Results per page", 10, 100, 50)

# generate buttons
st.sidebar.markdown("---")
st.sidebar.subheader("Generate Logs")

col1, col2 = st.sidebar.columns(2)
with col1:
    if st.button("ATM Logs"):
        from generators.atm import generate_normal_atm_traffic
        generate_normal_atm_traffic(20)
        st.rerun()

with col2:
    if st.button("API Logs"):
        from generators.api import generate_normal_api_traffic
        generate_normal_api_traffic(30)
        st.rerun()

if st.sidebar.button("IAM Logs", use_container_width=True):
    from generators.iam import generate_normal_iam_traffic
    generate_normal_iam_traffic(20)
    st.rerun()

# main content
# get log count
total_logs = get_log_count(log_type=log_type_filter)
st.metric("Total Logs", total_logs)

# fetch logs
logs = get_logs(
    log_type=log_type_filter,
    limit=limit,
    start_time=start_time,
)

# apply severity filter
if severity_filter:
    logs = [l for l in logs if l.get('severity') in severity_filter]

# apply search filter
if search_term:
    logs = [
        l for l in logs
        if search_term.lower() in json.dumps(l).lower()
    ]

st.caption(f"Showing {len(logs)} logs")

# display logs
if logs:
    # table view toggle
    view_mode = st.radio("View", ["Cards", "Table"], horizontal=True)

    if view_mode == "Table":
        import pandas as pd

        # flatten for table
        table_data = []
        for log in logs:
            raw = json.loads(log['raw_data']) if isinstance(log['raw_data'], str) else log['raw_data']
            row = {
                'ID': log['id'],
                'Timestamp': log['timestamp'],
                'Type': log['log_type'].upper(),
                'Severity': log['severity'],
                'Source': log['source'],
            }
            # add some raw data fields
            for key in ['ip', 'user_id', 'card_id', 'atm_id', 'endpoint']:
                if key in raw:
                    row[key] = raw[key]
            table_data.append(row)

        df = pd.DataFrame(table_data)
        st.dataframe(df, use_container_width=True)

    else:
        # card view
        for log in logs:
            raw = json.loads(log['raw_data']) if isinstance(log['raw_data'], str) else log['raw_data']

            # severity color
            sev = log['severity']
            if sev == 'critical':
                border_color = "#ff0000"
            elif sev == 'error':
                border_color = "#ff4444"
            elif sev == 'warning':
                border_color = "#ffaa00"
            else:
                border_color = "#00aa00"

            with st.container():
                cols = st.columns([1, 3, 2])

                with cols[0]:
                    st.caption(log['timestamp'][:19])
                    st.markdown(f"**{log['log_type'].upper()}**")
                    st.markdown(f"`{sev}`")

                with cols[1]:
                    # show relevant fields based on type
                    if log['log_type'] == 'atm':
                        st.write(f"🏧 ATM: {raw.get('atm_id', 'N/A')}")
                        st.write(f"Card: {raw.get('card_id', 'N/A')}")
                        st.write(f"Action: {raw.get('attempt_type', 'N/A')}")
                        if not raw.get('success', True):
                            st.error("FAILED")

                    elif log['log_type'] == 'api':
                        st.write(f"🔌 {raw.get('method', 'GET')} {raw.get('endpoint', '/')}")
                        st.write(f"IP: {raw.get('ip', 'N/A')}")
                        code = raw.get('response_code', 200)
                        if code >= 400:
                            st.error(f"Response: {code}")
                        else:
                            st.success(f"Response: {code}")

                    elif log['log_type'] == 'iam':
                        st.write(f"👤 User: {raw.get('user_id', 'N/A')}")
                        st.write(f"Event: {raw.get('event_type', 'N/A')}")
                        st.write(f"Location: {raw.get('location', 'N/A')}, {raw.get('country', '')}")
                        if raw.get('mfa_used') is False:
                            st.warning("No MFA")

                with cols[2]:
                    with st.expander("Raw Data"):
                        st.json(raw)

                st.markdown("---")

else:
    st.info("No logs found. Try generating some logs using the sidebar buttons.")

# log statistics
st.markdown("---")
st.subheader("Log Statistics")

if logs:
    import plotly.express as px
    import pandas as pd

    # severity distribution
    sev_counts = {}
    for log in logs:
        s = log['severity']
        sev_counts[s] = sev_counts.get(s, 0) + 1

    col1, col2 = st.columns(2)

    with col1:
        st.caption("Severity Distribution")
        df = pd.DataFrame([{'Severity': k, 'Count': v} for k, v in sev_counts.items()])
        fig = px.bar(df, x='Severity', y='Count', color='Severity')
        fig.update_layout(showlegend=False, margin=dict(t=10, b=10))
        st.plotly_chart(fig, use_container_width=True)

    with col2:
        st.caption("Logs by Source")
        src_counts = {}
        for log in logs[:100]:  # limit for performance
            s = log['source'] or 'unknown'
            src_counts[s] = src_counts.get(s, 0) + 1

        # top 10 sources
        top_sources = sorted(src_counts.items(), key=lambda x: x[1], reverse=True)[:10]
        df = pd.DataFrame([{'Source': k, 'Count': v} for k, v in top_sources])
        fig = px.bar(df, x='Count', y='Source', orientation='h')
        fig.update_layout(margin=dict(t=10, b=10))
        st.plotly_chart(fig, use_container_width=True)
