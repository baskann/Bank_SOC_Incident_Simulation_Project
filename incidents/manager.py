"""
incident manager - handles incident lifecycle
"""
import sys
import os
from datetime import datetime

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from database.db import (
    get_incident, get_incidents, update_incident,
    add_timeline_event, get_timeline, get_logs
)
from config import (
    STATUS_OPEN, STATUS_INVESTIGATING, STATUS_CONTAINED, STATUS_RESOLVED,
    SEVERITY_CRITICAL, SEVERITY_HIGH
)
import json


class IncidentManager:
    """handles incident operations and workflow"""

    def __init__(self):
        self.status_flow = [STATUS_OPEN, STATUS_INVESTIGATING, STATUS_CONTAINED, STATUS_RESOLVED]

    def get_incident_details(self, incident_id):
        """get full incident details with timeline and related logs"""
        incident = get_incident(incident_id)
        if not incident:
            return None

        # get timeline
        timeline = get_timeline(incident_id)

        # get related logs
        related_logs = []
        if incident.get('related_logs'):
            log_ids = incident['related_logs'].split(',')
            all_logs = get_logs(limit=500)
            related_logs = [l for l in all_logs if str(l['id']) in log_ids]

        return {
            'incident': incident,
            'timeline': timeline,
            'related_logs': related_logs,
        }

    def change_status(self, incident_id, new_status, actor='analyst'):
        """update incident status with validation"""
        incident = get_incident(incident_id)
        if not incident:
            return False, "Incident not found"

        current_status = incident['status']

        # validate status transition
        # allow going forward or back to investigating
        if new_status == current_status:
            return False, "Already in this status"

        update_incident(incident_id, status=new_status)
        add_timeline_event(
            incident_id,
            event_type='status_change',
            description=f"Status changed: {current_status} -> {new_status}",
            actor=actor
        )

        return True, f"Status updated to {new_status}"

    def assign_incident(self, incident_id, assignee, actor='system'):
        """assign incident to analyst"""
        incident = get_incident(incident_id)
        if not incident:
            return False, "Incident not found"

        update_incident(incident_id, assigned_to=assignee)
        add_timeline_event(
            incident_id,
            event_type='assignment',
            description=f"Assigned to {assignee}",
            actor=actor
        )

        return True, f"Assigned to {assignee}"

    def add_note(self, incident_id, note, actor='analyst'):
        """add investigation note"""
        incident = get_incident(incident_id)
        if not incident:
            return False, "Incident not found"

        # append to existing notes
        existing = incident.get('notes') or ''
        timestamp = datetime.now().strftime('%Y-%m-%d %H:%M')
        new_notes = f"{existing}\n[{timestamp}] {actor}: {note}".strip()

        update_incident(incident_id, notes=new_notes)
        add_timeline_event(
            incident_id,
            event_type='note_added',
            description=f"Note: {note[:50]}..." if len(note) > 50 else f"Note: {note}",
            actor=actor
        )

        return True, "Note added"

    def escalate_incident(self, incident_id, reason='', actor='analyst'):
        """mark incident as escalated"""
        incident = get_incident(incident_id)
        if not incident:
            return False, "Incident not found"

        if incident.get('escalated'):
            return False, "Already escalated"

        update_incident(incident_id, escalated=1)

        desc = f"Escalated to security lead"
        if reason:
            desc += f": {reason}"

        add_timeline_event(
            incident_id,
            event_type='escalation',
            description=desc,
            actor=actor
        )

        return True, "Incident escalated"

    def resolve_incident(self, incident_id, resolution_note='', actor='analyst'):
        """mark incident as resolved"""
        success, msg = self.change_status(incident_id, STATUS_RESOLVED, actor)

        if success and resolution_note:
            self.add_note(incident_id, f"Resolution: {resolution_note}", actor)

        return success, msg

    def get_open_incidents(self):
        """get all non-resolved incidents"""
        incidents = get_incidents(limit=100)
        return [i for i in incidents if i['status'] != STATUS_RESOLVED]

    def get_critical_incidents(self):
        """get critical and high severity open incidents"""
        open_incidents = self.get_open_incidents()
        return [
            i for i in open_incidents
            if i['severity'] in [SEVERITY_CRITICAL, SEVERITY_HIGH]
        ]

    def calculate_mttr(self):
        """
        calculate mean time to resolve (in hours)
        for resolved incidents
        """
        resolved = get_incidents(status=STATUS_RESOLVED, limit=100)
        if not resolved:
            return None

        total_hours = 0
        count = 0

        for inc in resolved:
            if inc.get('created_at') and inc.get('resolved_at'):
                try:
                    created = datetime.fromisoformat(inc['created_at'])
                    resolved_at = datetime.fromisoformat(inc['resolved_at'])
                    hours = (resolved_at - created).total_seconds() / 3600
                    total_hours += hours
                    count += 1
                except:
                    pass  # skip malformed dates

        return round(total_hours / count, 2) if count > 0 else None


# singleton
_manager = None

def get_manager():
    global _manager
    if _manager is None:
        _manager = IncidentManager()
    return _manager


if __name__ == "__main__":
    manager = get_manager()

    print("Open incidents:")
    for inc in manager.get_open_incidents():
        print(f"  [{inc['severity']}] {inc['title']}")

    mttr = manager.calculate_mttr()
    if mttr:
        print(f"\nMean Time To Resolve: {mttr} hours")
