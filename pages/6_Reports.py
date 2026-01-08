"""
reports page - generate and download reports
"""
import streamlit as st
import sys
import os
from datetime import datetime

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from database.db import get_incidents, init_db
from reports.generator import get_report_generator

init_db()

st.set_page_config(page_title="Reports", page_icon="📊", layout="wide")

st.title("📊 Reports")
st.caption("Generate and download incident reports")

generator = get_report_generator()

# check available features
col1, col2 = st.columns(2)
with col1:
    st.info(f"📦 Excel export: {'Available' if generator.pandas_ok else 'Not available (install pandas)'}")
with col2:
    st.info(f"📄 PDF export: {'Available' if generator.pdf_ok else 'Not available (install reportlab)'}")

st.markdown("---")

# tabs
tab1, tab2, tab3 = st.tabs(["📋 Summary Report", "📄 Incident Details", "⬇️ Export"])

with tab1:
    st.subheader("Incident Summary Report")

    # time range selector
    days = st.slider("Report period (days)", 1, 30, 7)

    if st.button("Generate Summary", type="primary"):
        with st.spinner("Generating report..."):
            summary = generator.generate_incident_summary(days=days)

        st.markdown(f"### Report Period: Last {days} days")
        st.caption(f"Generated: {summary['generated_at'][:16]}")

        # metrics
        col1, col2, col3, col4 = st.columns(4)

        with col1:
            st.metric("Total Incidents", summary['total_incidents'])

        with col2:
            st.metric("Escalated", summary['escalated'])

        with col3:
            st.metric("KVKK Relevant", summary['kvkk_relevant'])

        with col4:
            mttr = summary['mttr_hours']
            st.metric("MTTR", f"{mttr}h" if mttr else "N/A")

        st.markdown("---")

        # charts
        import plotly.express as px
        import pandas as pd

        chart_col1, chart_col2 = st.columns(2)

        with chart_col1:
            st.markdown("#### By Severity")
            if summary['by_severity']:
                df = pd.DataFrame([
                    {'Severity': k.upper(), 'Count': v}
                    for k, v in summary['by_severity'].items()
                ])
                colors = {'CRITICAL': '#ff0000', 'HIGH': '#ff6600', 'MEDIUM': '#ffcc00', 'LOW': '#00cc00'}
                fig = px.bar(df, x='Severity', y='Count', color='Severity', color_discrete_map=colors)
                fig.update_layout(showlegend=False, margin=dict(t=10, b=10))
                st.plotly_chart(fig, use_container_width=True)
            else:
                st.info("No data")

        with chart_col2:
            st.markdown("#### By Status")
            if summary['by_status']:
                df = pd.DataFrame([
                    {'Status': k.title(), 'Count': v}
                    for k, v in summary['by_status'].items()
                ])
                fig = px.pie(df, values='Count', names='Status', hole=0.4)
                fig.update_layout(margin=dict(t=10, b=10))
                st.plotly_chart(fig, use_container_width=True)
            else:
                st.info("No data")

        # incident type breakdown
        st.markdown("#### By Type")
        if summary['by_type']:
            for itype, count in summary['by_type'].items():
                st.markdown(f"- **{itype.replace('_', ' ').title()}**: {count}")
        else:
            st.info("No incidents")

        # incident list
        st.markdown("---")
        st.markdown("#### Incident List")

        if summary['incidents']:
            for inc in summary['incidents'][:15]:
                sev = inc['severity']
                icon = {'critical': '🔴', 'high': '🟠', 'medium': '🟡', 'low': '🟢'}.get(sev, '⚪')

                st.markdown(f"{icon} **#{inc['id']}** - {inc['title']}")
                st.caption(f"Type: {inc['incident_type']} | Status: {inc['status']} | {inc['created_at'][:16]}")

with tab2:
    st.subheader("Incident Detail Report")

    incidents = get_incidents(limit=50)

    if incidents:
        selected = st.selectbox(
            "Select incident",
            options=incidents,
            format_func=lambda x: f"#{x['id']} - {x['title'][:50]}"
        )

        if st.button("Generate Detail Report"):
            with st.spinner("Generating..."):
                report = generator.generate_incident_detail_report(selected['id'])

            if report:
                inc = report['incident']

                st.markdown(f"### Incident #{inc['id']}: {inc['title']}")
                st.caption(f"Generated: {report['generated_at'][:16]}")

                # basic info
                col1, col2, col3 = st.columns(3)
                with col1:
                    st.markdown(f"**Type:** {inc['incident_type']}")
                    st.markdown(f"**Severity:** {inc['severity'].upper()}")
                with col2:
                    st.markdown(f"**Status:** {inc['status']}")
                    st.markdown(f"**Escalated:** {'Yes' if inc.get('escalated') else 'No'}")
                with col3:
                    st.markdown(f"**KVKK Relevant:** {'Yes' if inc.get('kvkk_relevant') else 'No'}")
                    st.markdown(f"**Assigned:** {inc.get('assigned_to') or 'Unassigned'}")

                # description
                st.markdown("---")
                st.markdown("#### Description")
                st.text(inc.get('description') or 'No description')

                # timeline
                st.markdown("---")
                st.markdown("#### Timeline")

                if report['timeline']:
                    for event in report['timeline']:
                        st.markdown(f"**{event['created_at'][:16]}** - {event['description']}")
                        st.caption(f"Actor: {event['actor']} | Type: {event['event_type']}")
                else:
                    st.info("No timeline events")

                # compliance
                st.markdown("---")
                st.markdown("#### Compliance Checks")

                if report['compliance_checks']:
                    for check in report['compliance_checks']:
                        status = check['status']
                        icon = {'compliant': '✅', 'non_compliant': '❌', 'pending': '⏳'}.get(status, '➖')
                        st.markdown(f"{icon} **{check['framework'].upper()}** - {check['control_id']}: {status}")
                        if check.get('notes'):
                            st.caption(check['notes'])
                else:
                    st.info("No compliance checks performed")

                # notes
                if inc.get('notes'):
                    st.markdown("---")
                    st.markdown("#### Investigation Notes")
                    st.text_area("Notes", inc['notes'], height=150, disabled=True)
    else:
        st.info("No incidents available")

with tab3:
    st.subheader("Export Reports")

    export_days = st.slider("Export period (days)", 1, 30, 7, key="export_days")

    col1, col2 = st.columns(2)

    with col1:
        st.markdown("### Excel Export")

        if generator.pandas_ok:
            if st.button("📥 Generate Excel", use_container_width=True):
                with st.spinner("Generating Excel..."):
                    buffer, error = generator.generate_excel_report(days=export_days)

                if error:
                    st.error(f"Error: {error}")
                else:
                    filename = f"soc_report_{datetime.now().strftime('%Y%m%d_%H%M')}.xlsx"
                    st.download_button(
                        label="⬇️ Download Excel",
                        data=buffer,
                        file_name=filename,
                        mime="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                        use_container_width=True
                    )
        else:
            st.warning("Excel export requires pandas and openpyxl")
            st.code("pip install pandas openpyxl")

    with col2:
        st.markdown("### PDF Export")

        if generator.pdf_ok:
            if st.button("📥 Generate PDF", use_container_width=True):
                with st.spinner("Generating PDF..."):
                    buffer, error = generator.generate_pdf_report(days=export_days)

                if error:
                    st.error(f"Error: {error}")
                else:
                    filename = f"soc_report_{datetime.now().strftime('%Y%m%d_%H%M')}.pdf"
                    st.download_button(
                        label="⬇️ Download PDF",
                        data=buffer,
                        file_name=filename,
                        mime="application/pdf",
                        use_container_width=True
                    )
        else:
            st.warning("PDF export requires reportlab")
            st.code("pip install reportlab")

    # quick stats
    st.markdown("---")
    st.markdown("### Quick Stats")

    summary = generator.generate_incident_summary(days=export_days)

    stats_data = [
        ["Total Incidents", str(summary['total_incidents'])],
        ["Escalated", str(summary['escalated'])],
        ["KVKK Relevant", str(summary['kvkk_relevant'])],
        ["MTTR (hours)", str(summary['mttr_hours']) if summary['mttr_hours'] else "N/A"],
    ]

    st.table(stats_data)

# sidebar
st.sidebar.markdown("---")
st.sidebar.subheader("Report Info")
st.sidebar.markdown("""
**Available Reports:**

📋 **Summary Report**
Overview of incidents, severity breakdown, and key metrics.

📄 **Incident Detail**
Full details for a specific incident including timeline.

⬇️ **Export**
Download reports in Excel or PDF format.

**Tips:**
- Use Excel for data analysis
- Use PDF for stakeholder sharing
- Include compliance sections for audits
""")
