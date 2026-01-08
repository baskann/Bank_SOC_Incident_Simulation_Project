"""
escalation logic - determines when and how to escalate incidents
"""
import sys
import os
from datetime import datetime, timedelta

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from database.db import get_incident, get_incidents, update_incident, add_timeline_event
from config import (
    SEVERITY_CRITICAL, SEVERITY_HIGH, SEVERITY_MEDIUM,
    STATUS_OPEN, STATUS_INVESTIGATING
)


# escalation time limits (in minutes)
ESCALATION_TIMES = {
    SEVERITY_CRITICAL: 15,  # escalate if not handled in 15 min
    SEVERITY_HIGH: 60,      # 1 hour
    SEVERITY_MEDIUM: 240,   # 4 hours
}

# escalation targets by severity
ESCALATION_TARGETS = {
    SEVERITY_CRITICAL: ['security_lead', 'ciso', 'incident_commander'],
    SEVERITY_HIGH: ['security_lead', 'team_lead'],
    SEVERITY_MEDIUM: ['team_lead'],
}


def should_escalate(incident):
    """
    check if incident should be auto-escalated based on:
    1. time since creation vs severity threshold
    2. still in open status (not being worked on)
    """
    if incident.get('escalated'):
        return False, "Already escalated"

    if incident['status'] not in [STATUS_OPEN, STATUS_INVESTIGATING]:
        return False, "Not in escalatable status"

    severity = incident['severity']
    if severity not in ESCALATION_TIMES:
        return False, "No escalation rule for this severity"

    # check time
    try:
        created = datetime.fromisoformat(incident['created_at'])
    except:
        return False, "Invalid timestamp"

    elapsed_minutes = (datetime.now() - created).total_seconds() / 60
    threshold = ESCALATION_TIMES.get(severity, 999)

    if elapsed_minutes > threshold:
        return True, f"Exceeded {threshold} min threshold for {severity}"

    return False, f"Within time limit ({elapsed_minutes:.0f}/{threshold} min)"


def get_escalation_target(incident):
    """determine who should receive escalation"""
    severity = incident['severity']
    targets = ESCALATION_TARGETS.get(severity, ['team_lead'])

    # for kvkk relevant incidents, add compliance officer
    if incident.get('kvkk_relevant'):
        targets = targets + ['compliance_officer']

    return targets


def check_and_escalate(incident_id):
    """
    check single incident and escalate if needed

    returns (escalated: bool, message: str, targets: list)
    """
    incident = get_incident(incident_id)
    if not incident:
        return False, "Incident not found", []

    should, reason = should_escalate(incident)

    if not should:
        return False, reason, []

    targets = get_escalation_target(incident)

    # mark as escalated
    update_incident(incident_id, escalated=1)
    add_timeline_event(
        incident_id,
        event_type='auto_escalation',
        description=f"Auto-escalated: {reason}. Targets: {', '.join(targets)}",
        actor='system'
    )

    return True, reason, targets


def run_escalation_check():
    """
    check all open incidents for escalation
    this would typically run on a schedule
    """
    results = []

    # get open and investigating incidents
    incidents = get_incidents(limit=100)
    pending = [i for i in incidents if i['status'] in [STATUS_OPEN, STATUS_INVESTIGATING]]

    for incident in pending:
        escalated, reason, targets = check_and_escalate(incident['id'])

        if escalated:
            results.append({
                'incident_id': incident['id'],
                'title': incident['title'],
                'severity': incident['severity'],
                'reason': reason,
                'targets': targets,
            })

    return results


def get_escalation_stats():
    """get escalation statistics"""
    all_incidents = get_incidents(limit=500)

    total = len(all_incidents)
    escalated = sum(1 for i in all_incidents if i.get('escalated'))

    # group by severity
    by_severity = {}
    for sev in [SEVERITY_CRITICAL, SEVERITY_HIGH, SEVERITY_MEDIUM]:
        sev_incidents = [i for i in all_incidents if i['severity'] == sev]
        sev_escalated = [i for i in sev_incidents if i.get('escalated')]
        by_severity[sev] = {
            'total': len(sev_incidents),
            'escalated': len(sev_escalated),
            'rate': len(sev_escalated) / len(sev_incidents) if sev_incidents else 0
        }

    return {
        'total_incidents': total,
        'total_escalated': escalated,
        'escalation_rate': escalated / total if total else 0,
        'by_severity': by_severity,
    }


if __name__ == "__main__":
    print("Running escalation check...")
    results = run_escalation_check()

    if results:
        print(f"\nEscalated {len(results)} incident(s):")
        for r in results:
            print(f"  [{r['severity']}] {r['title']}")
            print(f"    Reason: {r['reason']}")
            print(f"    Targets: {', '.join(r['targets'])}")
    else:
        print("No incidents needed escalation")

    print("\nEscalation stats:")
    stats = get_escalation_stats()
    print(f"  Total: {stats['total_incidents']}")
    print(f"  Escalated: {stats['total_escalated']} ({stats['escalation_rate']*100:.1f}%)")
