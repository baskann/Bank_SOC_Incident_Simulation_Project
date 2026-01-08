"""
Bank SOC Incident Simulation Platform
main entry point
"""
import streamlit as st
import os
import sys

# add project root to path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from database.db import init_db, get_stats
from config import PAGE_TITLE

# page config - must be first streamlit command
st.set_page_config(
    page_title=PAGE_TITLE,
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

# init database on startup
init_db()


def main():
    # sidebar
    st.sidebar.title("🏦 Bank SOC")
    st.sidebar.markdown("---")

    # quick stats in sidebar
    stats = get_stats()

    st.sidebar.metric("Total Incidents", stats.get('total_incidents', 0))
    st.sidebar.metric("Unack. Alerts", stats.get('unack_alerts', 0))
    st.sidebar.metric("Total Logs", stats.get('total_logs', 0))

    st.sidebar.markdown("---")
    st.sidebar.caption("Bank SOC Incident Simulation")
    st.sidebar.caption("Educational Project")

    # main content
    st.title("🛡️ Bank SOC Dashboard")
    st.markdown("Welcome to the Security Operations Center simulation platform.")

    # overview cards
    col1, col2, col3, col4 = st.columns(4)

    with col1:
        open_count = stats.get('incidents_by_status', {}).get('open', 0)
        st.metric(
            label="Open Incidents",
            value=open_count,
            delta=stats.get('recent_incidents', 0),
            delta_color="inverse"
        )

    with col2:
        investigating = stats.get('incidents_by_status', {}).get('investigating', 0)
        st.metric(label="Investigating", value=investigating)

    with col3:
        critical = stats.get('incidents_by_severity', {}).get('critical', 0)
        high = stats.get('incidents_by_severity', {}).get('high', 0)
        st.metric(
            label="Critical/High",
            value=f"{critical}/{high}",
            delta="Needs attention" if critical > 0 else None,
            delta_color="inverse" if critical > 0 else "normal"
        )

    with col4:
        resolved = stats.get('incidents_by_status', {}).get('resolved', 0)
        st.metric(label="Resolved", value=resolved)

    st.markdown("---")

    # two column layout
    left_col, right_col = st.columns([2, 1])

    with left_col:
        st.subheader("📊 Log Distribution")

        logs_by_type = stats.get('logs_by_type', {})
        if logs_by_type:
            import plotly.express as px
            import pandas as pd

            df = pd.DataFrame([
                {'Type': k.upper(), 'Count': v}
                for k, v in logs_by_type.items()
            ])

            fig = px.pie(df, values='Count', names='Type', hole=0.4)
            fig.update_layout(margin=dict(t=0, b=0, l=0, r=0))
            st.plotly_chart(fig, use_container_width=True)
        else:
            st.info("No logs generated yet. Go to Logs page to generate sample data.")

    with right_col:
        st.subheader("⚡ Quick Actions")

        if st.button("🔄 Generate Sample Data", use_container_width=True):
            with st.spinner("Generating logs..."):
                from generators.atm import generate_normal_atm_traffic
                from generators.api import generate_normal_api_traffic
                from generators.iam import generate_normal_iam_traffic

                generate_normal_atm_traffic(30)
                generate_normal_api_traffic(50)
                generate_normal_iam_traffic(25)

                st.success("Generated sample logs!")
                st.rerun()

        if st.button("🎯 Simulate Attack", use_container_width=True):
            with st.spinner("Simulating attack scenarios..."):
                from generators.atm import generate_brute_force_scenario
                from generators.api import generate_api_abuse_scenario
                from generators.iam import generate_account_compromise_scenario

                generate_brute_force_scenario()
                generate_api_abuse_scenario()
                generate_account_compromise_scenario()

                st.success("Attack scenarios simulated!")
                st.rerun()

        if st.button("🔍 Run Detection", use_container_width=True):
            with st.spinner("Running detection engine..."):
                from detection.engine import get_engine

                engine = get_engine()
                result = engine.run_and_process(hours_back=24)

                if result['incidents_created'] > 0:
                    st.success(f"Created {result['incidents_created']} incident(s)!")
                else:
                    st.info("No new incidents detected.")
                st.rerun()

        st.markdown("---")

        st.subheader("📈 Severity Breakdown")
        sev_data = stats.get('incidents_by_severity', {})
        if sev_data:
            for sev in ['critical', 'high', 'medium', 'low']:
                count = sev_data.get(sev, 0)
                if sev == 'critical':
                    st.error(f"🔴 Critical: {count}")
                elif sev == 'high':
                    st.warning(f"🟠 High: {count}")
                elif sev == 'medium':
                    st.info(f"🟡 Medium: {count}")
                else:
                    st.success(f"🟢 Low: {count}")
        else:
            st.caption("No incidents yet")

    # footer
    st.markdown("---")
    st.caption("This is a simulation platform for educational purposes. No real banking data is used.")


if __name__ == "__main__":
    main()
