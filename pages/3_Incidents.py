"""
incidents page - incident management and investigation
"""
import streamlit as st
import sys
import os
import json

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from database.db import get_incidents, get_incident, get_timeline, init_db, get_alerts, acknowledge_alert
from incidents.manager import get_manager
from config import STATUS_OPEN, STATUS_INVESTIGATING, STATUS_CONTAINED, STATUS_RESOLVED

init_db()

st.set_page_config(page_title="Incidents", page_icon="🚨", layout="wide")

st.title("🚨 Incident Management")

# sidebar filters
st.sidebar.subheader("Filters")

status_filter = st.sidebar.selectbox(
    "Status",
    options=["All", "Open", "Investigating", "Contained", "Resolved"],
    index=0
)
status_val = None if status_filter == "All" else status_filter.lower()

severity_filter = st.sidebar.selectbox(
    "Severity",
    options=["All", "Critical", "High", "Medium", "Low"],
    index=0
)
sev_val = None if severity_filter == "All" else severity_filter.lower()

# detection shortcut
st.sidebar.markdown("---")
if st.sidebar.button("🔍 Run Detection", use_container_width=True):
    from detection.engine import get_engine
    engine = get_engine()
    result = engine.run_and_process(hours_back=24)
    if result['incidents_created'] > 0:
        st.sidebar.success(f"Created {result['incidents_created']} incidents!")
    else:
        st.sidebar.info("No new incidents")
    st.rerun()

# get incidents
incidents = get_incidents(status=status_val, severity=sev_val, limit=50)
manager = get_manager()

# tabs for list vs detail view
tab1, tab2, tab3 = st.tabs(["📋 Incident List", "🔎 Incident Detail", "⚠️ Alerts"])

with tab1:
    st.subheader("Active Incidents")

    if not incidents:
        st.info("No incidents found. Run detection or generate attack scenarios.")
    else:
        for inc in incidents:
            sev = inc['severity']
            if sev == 'critical':
                icon = "🔴"
                color = "red"
            elif sev == 'high':
                icon = "🟠"
                color = "orange"
            elif sev == 'medium':
                icon = "🟡"
                color = "yellow"
            else:
                icon = "🟢"
                color = "green"

            status = inc['status']
            escalated = "⬆️ ESCALATED" if inc.get('escalated') else ""

            col1, col2, col3, col4 = st.columns([3, 1, 1, 1])

            with col1:
                st.markdown(f"**{icon} {inc['title']}** {escalated}")
                st.caption(f"Type: {inc['incident_type']} | Created: {inc['created_at'][:16]}")

            with col2:
                st.markdown(f"`{sev.upper()}`")

            with col3:
                st.markdown(f"`{status}`")

            with col4:
                if st.button("View", key=f"view_{inc['id']}"):
                    st.session_state['selected_incident'] = inc['id']
                    st.rerun()

            st.markdown("---")

with tab2:
    st.subheader("Incident Details")

    # incident selector
    incident_ids = [inc['id'] for inc in incidents]
    if incident_ids:
        selected_id = st.selectbox(
            "Select Incident",
            options=incident_ids,
            index=0 if 'selected_incident' not in st.session_state else
                  incident_ids.index(st.session_state.get('selected_incident', incident_ids[0]))
                  if st.session_state.get('selected_incident') in incident_ids else 0,
            format_func=lambda x: f"#{x} - {next((i['title'] for i in incidents if i['id']==x), 'Unknown')}"
        )

        incident = get_incident(selected_id)

        if incident:
            # header
            col1, col2 = st.columns([3, 1])
            with col1:
                st.markdown(f"### {incident['title']}")
                st.caption(f"ID: {incident['id']} | Type: {incident['incident_type']}")

            with col2:
                sev = incident['severity']
                if sev == 'critical':
                    st.error(f"🔴 {sev.upper()}")
                elif sev == 'high':
                    st.warning(f"🟠 {sev.upper()}")
                elif sev == 'medium':
                    st.info(f"🟡 {sev.upper()}")
                else:
                    st.success(f"🟢 {sev.upper()}")

            # status and actions
            st.markdown("---")
            action_cols = st.columns(5)

            current_status = incident['status']
            statuses = ['open', 'investigating', 'contained', 'resolved']

            with action_cols[0]:
                new_status = st.selectbox("Status", statuses, index=statuses.index(current_status))
                if new_status != current_status:
                    if st.button("Update Status"):
                        manager.change_status(selected_id, new_status)
                        st.success(f"Status updated to {new_status}")
                        st.rerun()

            with action_cols[1]:
                assignee = st.text_input("Assign to", value=incident.get('assigned_to') or "")
                if st.button("Assign"):
                    if assignee:
                        manager.assign_incident(selected_id, assignee)
                        st.success(f"Assigned to {assignee}")
                        st.rerun()

            with action_cols[2]:
                if not incident.get('escalated'):
                    if st.button("⬆️ Escalate"):
                        manager.escalate_incident(selected_id, "Manual escalation")
                        st.warning("Incident escalated!")
                        st.rerun()
                else:
                    st.info("Already escalated")

            with action_cols[3]:
                if st.button("▶️ Run Playbook"):
                    from playbooks.runner import get_runner
                    runner = get_runner()
                    run_id, result = runner.run_playbook(selected_id)
                    if result.get('success'):
                        st.success("Playbook completed!")
                    else:
                        st.error("Playbook failed")
                    st.rerun()

            with action_cols[4]:
                if incident['status'] != 'resolved':
                    if st.button("✅ Resolve"):
                        manager.resolve_incident(selected_id, "Manually resolved")
                        st.success("Incident resolved!")
                        st.rerun()

            # description
            st.markdown("---")
            st.subheader("Description")
            st.text(incident.get('description') or 'No description')

            # timeline
            st.markdown("---")
            st.subheader("Timeline")

            timeline = get_timeline(selected_id)
            if timeline:
                for event in timeline:
                    event_type = event['event_type']
                    if event_type == 'created':
                        icon = "🆕"
                    elif event_type == 'status_change':
                        icon = "🔄"
                    elif event_type == 'escalation':
                        icon = "⬆️"
                    elif 'playbook' in event_type:
                        icon = "🤖"
                    else:
                        icon = "📝"

                    st.markdown(f"{icon} **{event['created_at'][:16]}** - {event['description']}")
                    st.caption(f"Actor: {event['actor']}")
            else:
                st.info("No timeline events")

            # notes
            st.markdown("---")
            st.subheader("Investigation Notes")

            if incident.get('notes'):
                st.text_area("Notes", value=incident['notes'], height=150, disabled=True)

            new_note = st.text_input("Add note")
            if st.button("Add Note"):
                if new_note:
                    manager.add_note(selected_id, new_note)
                    st.success("Note added")
                    st.rerun()

    else:
        st.info("No incidents to display")

with tab3:
    st.subheader("Alerts")

    alerts = get_alerts(limit=30)

    unack = [a for a in alerts if not a.get('acknowledged')]
    ack = [a for a in alerts if a.get('acknowledged')]

    st.markdown(f"**Unacknowledged: {len(unack)}** | Acknowledged: {len(ack)}")

    if unack:
        st.markdown("### Unacknowledged Alerts")
        for alert in unack:
            col1, col2 = st.columns([4, 1])
            with col1:
                st.warning(f"⚠️ {alert['message']}")
                st.caption(f"Rule: {alert['triggered_by']} | {alert['created_at'][:16]}")
            with col2:
                if st.button("Ack", key=f"ack_{alert['id']}"):
                    acknowledge_alert(alert['id'])
                    st.rerun()

    if ack:
        with st.expander(f"Acknowledged Alerts ({len(ack)})"):
            for alert in ack[:10]:
                st.markdown(f"✅ {alert['message']}")
                st.caption(f"{alert['created_at'][:16]}")
