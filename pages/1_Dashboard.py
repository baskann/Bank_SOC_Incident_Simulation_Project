"""
dashboard page - main overview with live stats
"""
import streamlit as st
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from database.db import get_stats, get_incidents, get_alerts, init_db
from incidents.escalation import run_escalation_check, get_escalation_stats

init_db()

st.set_page_config(page_title="Dashboard", page_icon="📊", layout="wide")

st.title("📊 SOC Dashboard")

# auto refresh option
auto_refresh = st.sidebar.checkbox("Auto-refresh (30s)", value=False)
if auto_refresh:
    st.sidebar.info("Page will refresh every 30 seconds")
    # streamlit doesn't have built-in auto-refresh, would need js injection

# get current stats
stats = get_stats()

# top metrics row
st.subheader("Current Status")
cols = st.columns(5)

with cols[0]:
    total = stats.get('total_incidents', 0)
    st.metric("Total Incidents", total)

with cols[1]:
    open_count = stats.get('incidents_by_status', {}).get('open', 0)
    investigating = stats.get('incidents_by_status', {}).get('investigating', 0)
    st.metric("Active", open_count + investigating)

with cols[2]:
    st.metric("Unack. Alerts", stats.get('unack_alerts', 0))

with cols[3]:
    critical = stats.get('incidents_by_severity', {}).get('critical', 0)
    st.metric("Critical", critical, delta_color="inverse")

with cols[4]:
    st.metric("Total Logs", stats.get('total_logs', 0))

st.markdown("---")

# charts row
chart_col1, chart_col2 = st.columns(2)

with chart_col1:
    st.subheader("Incidents by Status")

    status_data = stats.get('incidents_by_status', {})
    if status_data:
        import plotly.express as px
        import pandas as pd

        df = pd.DataFrame([
            {'Status': k.title(), 'Count': v}
            for k, v in status_data.items()
        ])

        colors = {
            'Open': '#ff4b4b',
            'Investigating': '#ffa500',
            'Contained': '#0066cc',
            'Resolved': '#00cc00',
        }

        fig = px.bar(df, x='Status', y='Count', color='Status',
                     color_discrete_map=colors)
        fig.update_layout(showlegend=False, margin=dict(t=10, b=10))
        st.plotly_chart(fig, use_container_width=True)
    else:
        st.info("No incident data yet")

with chart_col2:
    st.subheader("Incidents by Severity")

    sev_data = stats.get('incidents_by_severity', {})
    if sev_data:
        import plotly.express as px
        import pandas as pd

        # order by severity
        order = ['critical', 'high', 'medium', 'low']
        df = pd.DataFrame([
            {'Severity': k.upper(), 'Count': sev_data.get(k, 0)}
            for k in order if k in sev_data
        ])

        colors = {
            'CRITICAL': '#ff0000',
            'HIGH': '#ff6600',
            'MEDIUM': '#ffcc00',
            'LOW': '#00cc00',
        }

        fig = px.pie(df, values='Count', names='Severity',
                     color='Severity', color_discrete_map=colors)
        fig.update_layout(margin=dict(t=10, b=10))
        st.plotly_chart(fig, use_container_width=True)
    else:
        st.info("No incident data yet")

st.markdown("---")

# recent activity
left, right = st.columns([2, 1])

with left:
    st.subheader("Recent Incidents")

    incidents = get_incidents(limit=10)
    if incidents:
        for inc in incidents:
            sev = inc['severity']
            if sev == 'critical':
                icon = "🔴"
            elif sev == 'high':
                icon = "🟠"
            elif sev == 'medium':
                icon = "🟡"
            else:
                icon = "🟢"

            status_badge = f"`{inc['status']}`"

            with st.expander(f"{icon} {inc['title']} {status_badge}"):
                st.write(f"**Type:** {inc['incident_type']}")
                st.write(f"**Created:** {inc['created_at']}")
                if inc.get('description'):
                    st.text(inc['description'][:200])
    else:
        st.info("No incidents yet. Generate some sample data from the main page.")

with right:
    st.subheader("Unacknowledged Alerts")

    alerts = get_alerts(acknowledged=False, limit=5)
    if alerts:
        for alert in alerts:
            st.warning(f"⚠️ {alert['message']}")
            st.caption(f"Triggered by: {alert['triggered_by']} at {alert['created_at']}")
    else:
        st.success("✅ All alerts acknowledged")

    st.markdown("---")

    st.subheader("Escalation Status")
    esc_stats = get_escalation_stats()

    st.metric(
        "Escalation Rate",
        f"{esc_stats['escalation_rate']*100:.1f}%",
    )

    if st.button("Run Escalation Check"):
        results = run_escalation_check()
        if results:
            st.warning(f"Escalated {len(results)} incident(s)")
            for r in results:
                st.write(f"- {r['title']}")
        else:
            st.success("No incidents need escalation")

# log activity
st.markdown("---")
st.subheader("Log Activity by Type")

logs_by_type = stats.get('logs_by_type', {})
if logs_by_type:
    log_cols = st.columns(len(logs_by_type))
    for i, (log_type, count) in enumerate(logs_by_type.items()):
        with log_cols[i]:
            if log_type == 'atm':
                st.metric("🏧 ATM Logs", count)
            elif log_type == 'api':
                st.metric("🔌 API Logs", count)
            elif log_type == 'iam':
                st.metric("👤 IAM Logs", count)
            else:
                st.metric(f"{log_type.upper()} Logs", count)
