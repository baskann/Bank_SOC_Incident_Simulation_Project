"""
kvkk (turkish gdpr) compliance checker
evaluates incidents for personal data exposure and notification requirements
"""
import sys
import os
from datetime import datetime, timedelta

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from database.db import (
    get_incident, create_compliance_check, get_compliance_checks,
    add_timeline_event
)
from config import KVKK_NOTIFICATION_DEADLINE


# kvkk relevant data categories
DATA_CATEGORIES = {
    'identity': 'Kimlik Bilgileri (Identity Data)',
    'contact': 'Iletisim Bilgileri (Contact Data)',
    'financial': 'Finansal Bilgiler (Financial Data)',
    'location': 'Konum Bilgileri (Location Data)',
    'biometric': 'Biyometrik Veri (Biometric Data)',
    'health': 'Saglik Bilgileri (Health Data)',
    'criminal': 'Sabika Kaydi (Criminal Records)',
}

# incident type to data category mapping
INCIDENT_DATA_MAPPING = {
    'atm_bruteforce': ['identity', 'financial'],
    'api_abuse': [],  # usually no personal data
    'account_compromise': ['identity', 'contact', 'financial'],
    'policy_violation': ['identity'],
}


class KVKKChecker:
    def __init__(self):
        self.notification_deadline_hours = KVKK_NOTIFICATION_DEADLINE

    def check_incident(self, incident_id):
        """
        evaluate incident for kvkk compliance

        returns assessment with:
        - is_relevant: does this incident involve personal data
        - data_categories: what types of data are affected
        - notification_required: do we need to notify authorities
        - deadline: when notification must be sent
        - recommendations: what actions to take
        """
        incident = get_incident(incident_id)
        if not incident:
            return {'error': 'Incident not found'}

        incident_type = incident.get('incident_type', '')
        is_kvkk_relevant = incident.get('kvkk_relevant', False)

        # determine affected data categories
        affected_data = INCIDENT_DATA_MAPPING.get(incident_type, [])

        # assess severity of exposure
        severity = incident.get('severity', 'low')
        high_severity = severity in ['critical', 'high']

        # check if notification is required
        # generally required if: high severity + personal data involved
        notification_required = is_kvkk_relevant and high_severity and len(affected_data) > 0

        # calculate deadline
        created = datetime.fromisoformat(incident['created_at'])
        deadline = created + timedelta(hours=self.notification_deadline_hours)

        # build recommendations
        recommendations = []

        if is_kvkk_relevant:
            recommendations.append("Document all affected data subjects")
            recommendations.append("Assess scope of potential data exposure")

            if notification_required:
                recommendations.append(f"Notify KVKK authority within {self.notification_deadline_hours} hours")
                recommendations.append("Prepare data breach notification report")
                recommendations.append("Consider notifying affected individuals")

            if 'financial' in affected_data:
                recommendations.append("Coordinate with fraud prevention team")

            if 'identity' in affected_data:
                recommendations.append("Monitor for identity theft indicators")
        else:
            recommendations.append("No personal data involved - standard incident handling")

        assessment = {
            'incident_id': incident_id,
            'is_relevant': is_kvkk_relevant,
            'data_categories': affected_data,
            'data_category_names': [DATA_CATEGORIES.get(d, d) for d in affected_data],
            'notification_required': notification_required,
            'deadline': deadline.isoformat() if notification_required else None,
            'hours_remaining': max(0, (deadline - datetime.now()).total_seconds() / 3600) if notification_required else None,
            'severity': severity,
            'recommendations': recommendations,
            'checked_at': datetime.now().isoformat(),
        }

        # record the check
        status = 'pending' if notification_required else 'compliant'
        create_compliance_check(
            incident_id=incident_id,
            framework='kvkk',
            control_id='Art.12',  # notification requirement article
            status=status,
            notes=f"Data categories: {', '.join(affected_data) or 'none'}"
        )

        add_timeline_event(
            incident_id,
            'compliance_check',
            f"KVKK assessment completed. Notification required: {notification_required}",
            'system'
        )

        return assessment

    def get_notification_status(self, incident_id):
        """check if kvkk notification has been sent"""
        checks = get_compliance_checks(incident_id=incident_id, framework='kvkk')

        sent = any(c['status'] == 'compliant' and 'notified' in c.get('notes', '').lower() for c in checks)

        return {
            'incident_id': incident_id,
            'notification_sent': sent,
            'checks': checks,
        }

    def mark_notification_sent(self, incident_id):
        """mark that kvkk notification has been sent"""
        create_compliance_check(
            incident_id=incident_id,
            framework='kvkk',
            control_id='Art.12',
            status='compliant',
            notes='Authority notification sent'
        )

        add_timeline_event(
            incident_id,
            'compliance_action',
            'KVKK authority notification sent',
            'analyst'
        )

        return {'status': 'recorded', 'incident_id': incident_id}

    def get_pending_notifications(self):
        """get incidents that still need kvkk notification"""
        from database.db import get_incidents

        all_incidents = get_incidents(limit=100)
        pending = []

        for inc in all_incidents:
            if not inc.get('kvkk_relevant'):
                continue
            if inc['status'] == 'resolved':
                continue

            # check if already notified
            status = self.get_notification_status(inc['id'])
            if not status['notification_sent']:
                # calculate deadline
                created = datetime.fromisoformat(inc['created_at'])
                deadline = created + timedelta(hours=self.notification_deadline_hours)
                hours_left = (deadline - datetime.now()).total_seconds() / 3600

                pending.append({
                    'incident': inc,
                    'deadline': deadline.isoformat(),
                    'hours_remaining': max(0, hours_left),
                    'overdue': hours_left < 0,
                })

        return pending

    def generate_checklist(self, incident_id):
        """generate kvkk compliance checklist for incident"""
        incident = get_incident(incident_id)
        if not incident:
            return {'error': 'Incident not found'}

        checklist = [
            {'item': 'Identify affected data subjects', 'required': True, 'completed': False},
            {'item': 'Document data categories involved', 'required': True, 'completed': False},
            {'item': 'Assess potential impact on data subjects', 'required': True, 'completed': False},
            {'item': 'Determine if breach is notifiable', 'required': True, 'completed': False},
            {'item': 'Prepare breach notification report', 'required': incident.get('kvkk_relevant', False), 'completed': False},
            {'item': 'Notify KVKK authority (if required)', 'required': False, 'completed': False},
            {'item': 'Notify affected data subjects (if high risk)', 'required': False, 'completed': False},
            {'item': 'Document remediation actions', 'required': True, 'completed': False},
            {'item': 'Update security measures', 'required': True, 'completed': False},
            {'item': 'Conduct post-incident review', 'required': True, 'completed': False},
        ]

        return {
            'incident_id': incident_id,
            'checklist': checklist,
            'total_items': len(checklist),
            'required_items': sum(1 for c in checklist if c['required']),
        }


# singleton
_checker = None

def get_kvkk_checker():
    global _checker
    if _checker is None:
        _checker = KVKKChecker()
    return _checker


if __name__ == "__main__":
    checker = get_kvkk_checker()

    print("KVKK Data Categories:")
    for key, name in DATA_CATEGORIES.items():
        print(f"  - {key}: {name}")

    print(f"\nNotification deadline: {checker.notification_deadline_hours} hours")

    pending = checker.get_pending_notifications()
    print(f"\nPending notifications: {len(pending)}")
