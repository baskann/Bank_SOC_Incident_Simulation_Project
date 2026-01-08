"""
compliance page - kvkk and iso 27001 compliance tracking
"""
import streamlit as st
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from database.db import get_incidents, init_db
from compliance.kvkk import get_kvkk_checker, DATA_CATEGORIES
from compliance.iso27001 import get_iso_mapper, ISO_CONTROLS

init_db()

st.set_page_config(page_title="Compliance", page_icon="📋", layout="wide")

st.title("📋 Compliance Management")
st.caption("KVKK and ISO 27001 compliance tracking")

kvkk = get_kvkk_checker()
iso = get_iso_mapper()

# tabs
tab1, tab2, tab3 = st.tabs(["🇹🇷 KVKK", "🌍 ISO 27001", "📊 Compliance Dashboard"])

with tab1:
    st.subheader("KVKK (Turkish GDPR) Compliance")

    # pending notifications
    st.markdown("### Pending Notifications")
    pending = kvkk.get_pending_notifications()

    if pending:
        st.warning(f"⚠️ {len(pending)} incident(s) may require KVKK notification")

        for p in pending:
            inc = p['incident']
            hours_left = p['hours_remaining']

            if p['overdue']:
                st.error(f"🚨 **OVERDUE** - #{inc['id']}: {inc['title']}")
            elif hours_left < 24:
                st.warning(f"⏰ **{hours_left:.1f}h remaining** - #{inc['id']}: {inc['title']}")
            else:
                st.info(f"#{inc['id']}: {inc['title']} - {hours_left:.1f}h remaining")

            col1, col2 = st.columns([3, 1])
            with col1:
                st.caption(f"Deadline: {p['deadline']}")
            with col2:
                if st.button("Mark Notified", key=f"kvkk_notif_{inc['id']}"):
                    kvkk.mark_notification_sent(inc['id'])
                    st.success("Marked as notified")
                    st.rerun()
    else:
        st.success("✅ No pending KVKK notifications")

    st.markdown("---")

    # assess incident
    st.markdown("### Assess Incident")
    incidents = get_incidents(limit=50)
    kvkk_incidents = [i for i in incidents if i.get('kvkk_relevant')]

    if kvkk_incidents:
        selected = st.selectbox(
            "Select KVKK-relevant incident",
            options=kvkk_incidents,
            format_func=lambda x: f"#{x['id']} - {x['title'][:40]}"
        )

        if st.button("Run KVKK Assessment"):
            result = kvkk.check_incident(selected['id'])

            st.markdown("#### Assessment Results")

            col1, col2 = st.columns(2)
            with col1:
                st.metric("KVKK Relevant", "Yes" if result['is_relevant'] else "No")
                st.metric("Notification Required", "Yes" if result['notification_required'] else "No")

            with col2:
                st.markdown("**Affected Data Categories:**")
                for cat in result.get('data_category_names', []):
                    st.markdown(f"- {cat}")

            st.markdown("**Recommendations:**")
            for rec in result.get('recommendations', []):
                st.markdown(f"- {rec}")

            if result.get('deadline'):
                st.warning(f"⏰ Notification deadline: {result['deadline']}")
    else:
        st.info("No KVKK-relevant incidents found")

    # data categories reference
    st.markdown("---")
    st.markdown("### Data Categories Reference")

    with st.expander("KVKK Data Categories"):
        for key, name in DATA_CATEGORIES.items():
            st.markdown(f"- **{key}**: {name}")

with tab2:
    st.subheader("ISO 27001 Compliance")

    # control summary
    st.markdown("### Control Status Overview")

    summary = iso.get_control_summary()

    # group by category
    categories = {'organizational': [], 'access': [], 'technical': []}
    for ctrl_id, data in summary.items():
        cat = data.get('category', 'organizational')
        categories[cat].append((ctrl_id, data))

    cols = st.columns(3)

    with cols[0]:
        st.markdown("**Organizational Controls**")
        for ctrl_id, data in categories['organizational']:
            rate = data.get('compliance_rate')
            if rate is not None:
                if rate >= 80:
                    st.success(f"✅ {ctrl_id}: {rate:.0f}%")
                elif rate >= 50:
                    st.warning(f"⚠️ {ctrl_id}: {rate:.0f}%")
                else:
                    st.error(f"❌ {ctrl_id}: {rate:.0f}%")
            else:
                st.info(f"➖ {ctrl_id}: Not assessed")

    with cols[1]:
        st.markdown("**Access Controls**")
        for ctrl_id, data in categories['access']:
            rate = data.get('compliance_rate')
            if rate is not None:
                if rate >= 80:
                    st.success(f"✅ {ctrl_id}: {rate:.0f}%")
                elif rate >= 50:
                    st.warning(f"⚠️ {ctrl_id}: {rate:.0f}%")
                else:
                    st.error(f"❌ {ctrl_id}: {rate:.0f}%")
            else:
                st.info(f"➖ {ctrl_id}: Not assessed")

    with cols[2]:
        st.markdown("**Technical Controls**")
        for ctrl_id, data in categories['technical']:
            rate = data.get('compliance_rate')
            if rate is not None:
                if rate >= 80:
                    st.success(f"✅ {ctrl_id}: {rate:.0f}%")
                elif rate >= 50:
                    st.warning(f"⚠️ {ctrl_id}: {rate:.0f}%")
                else:
                    st.error(f"❌ {ctrl_id}: {rate:.0f}%")
            else:
                st.info(f"➖ {ctrl_id}: Not assessed")

    st.markdown("---")

    # assess incident
    st.markdown("### Assess Incident")
    incidents = get_incidents(limit=50)

    if incidents:
        selected = st.selectbox(
            "Select incident for ISO assessment",
            options=incidents,
            format_func=lambda x: f"#{x['id']} - {x['title'][:40]}",
            key="iso_incident"
        )

        if st.button("Run ISO 27001 Assessment"):
            result = iso.assess_incident(selected['id'])

            st.markdown("#### Assessment Results")

            col1, col2 = st.columns(2)
            with col1:
                score = result.get('compliance_score', 0)
                if score >= 80:
                    st.success(f"Compliance Score: {score}%")
                elif score >= 50:
                    st.warning(f"Compliance Score: {score}%")
                else:
                    st.error(f"Compliance Score: {score}%")

            with col2:
                st.metric("Controls Assessed", result.get('controls_assessed', 0))
                st.metric("Controls Compliant", result.get('controls_compliant', 0))

            st.markdown("**Control Assessments:**")
            for assessment in result.get('assessments', []):
                status = assessment['status']
                if status == 'compliant':
                    st.success(f"✅ {assessment['control_id']}: {assessment['control_name']}")
                elif status == 'non_compliant':
                    st.error(f"❌ {assessment['control_id']}: {assessment['control_name']}")
                else:
                    st.warning(f"⏳ {assessment['control_id']}: {assessment['control_name']}")
                st.caption(f"   {assessment['notes']}")
    else:
        st.info("No incidents to assess")

    # controls reference
    st.markdown("---")
    with st.expander("ISO 27001 Controls Reference"):
        for ctrl_id, ctrl in ISO_CONTROLS.items():
            st.markdown(f"**{ctrl_id}**: {ctrl['name']}")
            st.caption(ctrl['description'])

with tab3:
    st.subheader("Compliance Dashboard")

    # overall metrics
    report_data = iso.generate_report_data()

    col1, col2, col3, col4 = st.columns(4)

    with col1:
        st.metric("Total Incidents", report_data['total_incidents'])

    with col2:
        st.metric("Compliance Checks", report_data['total_checks'])

    with col3:
        rate = report_data.get('overall_compliance_rate', 0)
        st.metric("Overall Compliance", f"{rate:.1f}%")

    with col4:
        pending_kvkk = len(kvkk.get_pending_notifications())
        st.metric("Pending KVKK", pending_kvkk)

    st.markdown("---")

    # compliance by framework
    col1, col2 = st.columns(2)

    with col1:
        st.markdown("### ISO 27001 Status")
        import plotly.express as px
        import pandas as pd

        if report_data['total_checks'] > 0:
            df = pd.DataFrame([
                {'Status': 'Compliant', 'Count': report_data['compliant']},
                {'Status': 'Non-Compliant', 'Count': report_data['non_compliant']},
                {'Status': 'Pending', 'Count': report_data['pending']},
            ])

            colors = {'Compliant': '#00cc00', 'Non-Compliant': '#ff0000', 'Pending': '#ffaa00'}
            fig = px.pie(df, values='Count', names='Status', color='Status',
                         color_discrete_map=colors)
            fig.update_layout(margin=dict(t=10, b=10))
            st.plotly_chart(fig, use_container_width=True)
        else:
            st.info("No compliance checks performed yet")

    with col2:
        st.markdown("### KVKK Status")

        kvkk_incidents = [i for i in get_incidents(limit=100) if i.get('kvkk_relevant')]
        total_kvkk = len(kvkk_incidents)
        pending_count = len(kvkk.get_pending_notifications())

        if total_kvkk > 0:
            df = pd.DataFrame([
                {'Status': 'Handled', 'Count': total_kvkk - pending_count},
                {'Status': 'Pending Notification', 'Count': pending_count},
            ])

            colors = {'Handled': '#00cc00', 'Pending Notification': '#ffaa00'}
            fig = px.pie(df, values='Count', names='Status', color='Status',
                         color_discrete_map=colors)
            fig.update_layout(margin=dict(t=10, b=10))
            st.plotly_chart(fig, use_container_width=True)
        else:
            st.info("No KVKK-relevant incidents")

    # action items
    st.markdown("---")
    st.markdown("### Action Items")

    action_items = []

    # check for overdue kvkk
    for p in kvkk.get_pending_notifications():
        if p['overdue']:
            action_items.append(("🚨 URGENT", f"KVKK notification overdue for incident #{p['incident']['id']}"))
        elif p['hours_remaining'] < 24:
            action_items.append(("⚠️ Warning", f"KVKK deadline approaching for incident #{p['incident']['id']}"))

    # check for non-compliant controls
    if report_data['non_compliant'] > 0:
        action_items.append(("📋 Review", f"{report_data['non_compliant']} ISO 27001 controls marked non-compliant"))

    if action_items:
        for priority, item in action_items:
            if "URGENT" in priority:
                st.error(f"{priority}: {item}")
            elif "Warning" in priority:
                st.warning(f"{priority}: {item}")
            else:
                st.info(f"{priority}: {item}")
    else:
        st.success("✅ No outstanding compliance actions")
