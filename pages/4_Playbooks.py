"""
playbooks page - automated response playbooks
"""
import streamlit as st
import sys
import os
import json

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from database.db import get_incidents, get_playbook_runs, init_db
from playbooks.runner import get_runner, PLAYBOOKS

init_db()

st.set_page_config(page_title="Playbooks", page_icon="📖", layout="wide")

st.title("📖 Response Playbooks")
st.caption("Automated incident response workflows")

runner = get_runner()

# tabs
tab1, tab2, tab3 = st.tabs(["📚 Available Playbooks", "▶️ Run Playbook", "📜 Run History"])

with tab1:
    st.subheader("Available Playbooks")

    for pb_id, pb in PLAYBOOKS.items():
        with st.expander(f"**{pb['name']}** - {pb['incident_type']}", expanded=False):
            st.markdown(f"**Description:** {pb['description']}")
            st.markdown(f"**Incident Type:** `{pb['incident_type']}`")

            st.markdown("**Steps:**")
            for i, step in enumerate(pb['steps'], 1):
                required = "🔴 Required" if step['required'] else "⚪ Optional"
                st.markdown(f"{i}. {step['name']} ({required})")
                st.caption(f"   Action: `{step['action']}`")

with tab2:
    st.subheader("Run Playbook")

    # get open incidents
    incidents = get_incidents(limit=50)
    active_incidents = [i for i in incidents if i['status'] not in ['resolved']]

    if not active_incidents:
        st.warning("No active incidents to run playbooks on.")
        st.info("Generate attack scenarios and run detection first.")
    else:
        col1, col2 = st.columns(2)

        with col1:
            selected_incident = st.selectbox(
                "Select Incident",
                options=active_incidents,
                format_func=lambda x: f"#{x['id']} - {x['title'][:50]}"
            )

        with col2:
            # suggest matching playbook
            suggested_pb = None
            if selected_incident:
                inc_type = selected_incident['incident_type']
                for pb_id, pb in PLAYBOOKS.items():
                    if pb['incident_type'] == inc_type:
                        suggested_pb = pb_id
                        break

            pb_options = list(PLAYBOOKS.keys())
            default_idx = pb_options.index(suggested_pb) if suggested_pb else 0

            selected_pb = st.selectbox(
                "Select Playbook",
                options=pb_options,
                index=default_idx,
                format_func=lambda x: PLAYBOOKS[x]['name']
            )

        if selected_incident and selected_pb:
            st.markdown("---")

            # show playbook details
            pb = PLAYBOOKS[selected_pb]
            st.markdown(f"**Playbook:** {pb['name']}")
            st.markdown(f"**Target Incident:** #{selected_incident['id']} - {selected_incident['title']}")

            # options
            skip_optional = st.checkbox("Skip optional steps", value=False)

            st.markdown("**Steps to execute:**")
            for step in pb['steps']:
                if skip_optional and not step['required']:
                    st.markdown(f"- ~~{step['name']}~~ (skipped)")
                else:
                    st.markdown(f"- {step['name']}")

            st.markdown("---")

            if st.button("▶️ Execute Playbook", type="primary", use_container_width=True):
                with st.spinner("Executing playbook..."):
                    run_id, result = runner.run_playbook(
                        selected_incident['id'],
                        playbook_id=selected_pb,
                        skip_optional=skip_optional
                    )

                if result.get('success'):
                    st.success("✅ Playbook executed successfully!")
                else:
                    st.error("❌ Playbook execution failed")

                # show results
                st.markdown("### Execution Results")

                for step_result in result.get('steps', []):
                    if step_result.get('skipped'):
                        st.info(f"⏭️ {step_result['name']} - Skipped")
                    elif step_result.get('result', {}).get('status') == 'success':
                        st.success(f"✅ {step_result['name']}")
                        with st.expander("Details"):
                            st.json(step_result['result'])
                    else:
                        st.error(f"❌ {step_result['name']}")

with tab3:
    st.subheader("Playbook Run History")

    runs = get_playbook_runs(limit=30)

    if not runs:
        st.info("No playbook runs yet")
    else:
        for run in runs:
            status = run['status']
            if status == 'completed':
                icon = "✅"
            elif status == 'running':
                icon = "🔄"
            else:
                icon = "❌"

            with st.expander(f"{icon} {run['playbook_name']} - Incident #{run['incident_id']} ({run['started_at'][:16]})"):
                st.markdown(f"**Status:** {status}")
                st.markdown(f"**Started:** {run['started_at']}")
                st.markdown(f"**Finished:** {run['finished_at'] or 'In progress'}")

                # show completed steps
                steps = json.loads(run['steps_completed']) if run['steps_completed'] else []
                if steps:
                    st.markdown("**Completed steps:**")
                    for step in steps:
                        st.markdown(f"- ✓ {step}")

                # show result if available
                if run['result']:
                    with st.expander("Full Result"):
                        try:
                            st.json(json.loads(run['result']))
                        except:
                            st.text(run['result'])

# sidebar info
st.sidebar.markdown("---")
st.sidebar.subheader("Playbook Info")
st.sidebar.markdown("""
**What are playbooks?**

Playbooks are automated response procedures that execute predefined actions when an incident is detected.

**Benefits:**
- Consistent response
- Faster remediation
- Reduced human error
- Audit trail

**Available actions:**
- Block cards/IPs
- Suspend accounts
- Reset credentials
- Send notifications
- Create tickets
""")
