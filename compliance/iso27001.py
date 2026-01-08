"""
iso 27001 compliance mapping
maps incidents and responses to iso 27001 controls
"""
import sys
import os
from datetime import datetime

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from database.db import (
    get_incident, get_incidents, create_compliance_check,
    get_compliance_checks, add_timeline_event
)


# iso 27001:2022 annex a controls relevant to incident management
ISO_CONTROLS = {
    # organizational controls
    'A.5.24': {
        'name': 'Information security incident management planning and preparation',
        'description': 'Plan and prepare for managing information security incidents',
        'category': 'organizational',
    },
    'A.5.25': {
        'name': 'Assessment and decision on information security events',
        'description': 'Assess information security events and decide if they are incidents',
        'category': 'organizational',
    },
    'A.5.26': {
        'name': 'Response to information security incidents',
        'description': 'Respond to information security incidents per documented procedures',
        'category': 'organizational',
    },
    'A.5.27': {
        'name': 'Learning from information security incidents',
        'description': 'Learn from incidents to reduce likelihood or impact of future incidents',
        'category': 'organizational',
    },
    'A.5.28': {
        'name': 'Collection of evidence',
        'description': 'Collect and preserve evidence related to incidents',
        'category': 'organizational',
    },

    # access control
    'A.5.15': {
        'name': 'Access control',
        'description': 'Rules for access to information and assets',
        'category': 'access',
    },
    'A.5.16': {
        'name': 'Identity management',
        'description': 'Manage identity lifecycle',
        'category': 'access',
    },
    'A.5.17': {
        'name': 'Authentication information',
        'description': 'Control allocation and management of authentication',
        'category': 'access',
    },

    # technological controls
    'A.8.15': {
        'name': 'Logging',
        'description': 'Produce, protect and analyse logs',
        'category': 'technical',
    },
    'A.8.16': {
        'name': 'Monitoring activities',
        'description': 'Monitor networks, systems and applications for anomalies',
        'category': 'technical',
    },
    'A.8.20': {
        'name': 'Networks security',
        'description': 'Secure networks and network services',
        'category': 'technical',
    },
}

# incident type to relevant controls mapping
INCIDENT_CONTROLS = {
    'atm_bruteforce': ['A.5.25', 'A.5.26', 'A.5.17', 'A.8.16', 'A.5.28'],
    'api_abuse': ['A.5.25', 'A.5.26', 'A.8.15', 'A.8.16', 'A.8.20'],
    'account_compromise': ['A.5.25', 'A.5.26', 'A.5.15', 'A.5.16', 'A.5.17', 'A.5.28'],
    'policy_violation': ['A.5.25', 'A.5.15', 'A.5.17'],
}


class ISO27001Mapper:
    def __init__(self):
        self.controls = ISO_CONTROLS

    def get_relevant_controls(self, incident_type):
        """get iso controls relevant to an incident type"""
        control_ids = INCIDENT_CONTROLS.get(incident_type, ['A.5.25', 'A.5.26'])

        controls = []
        for cid in control_ids:
            if cid in self.controls:
                ctrl = self.controls[cid].copy()
                ctrl['control_id'] = cid
                controls.append(ctrl)

        return controls

    def assess_incident(self, incident_id):
        """
        assess incident against iso 27001 controls

        returns control mapping and compliance status
        """
        incident = get_incident(incident_id)
        if not incident:
            return {'error': 'Incident not found'}

        incident_type = incident.get('incident_type', '')
        relevant_controls = self.get_relevant_controls(incident_type)

        # assess each control
        assessments = []
        for ctrl in relevant_controls:
            assessment = self._assess_control(incident, ctrl)
            assessments.append(assessment)

            # record in db
            create_compliance_check(
                incident_id=incident_id,
                framework='iso27001',
                control_id=ctrl['control_id'],
                status=assessment['status'],
                notes=assessment['notes']
            )

        # calculate overall score
        compliant_count = sum(1 for a in assessments if a['status'] == 'compliant')
        total = len(assessments)
        score = (compliant_count / total * 100) if total > 0 else 0

        add_timeline_event(
            incident_id,
            'compliance_check',
            f"ISO 27001 assessment: {score:.0f}% compliant ({compliant_count}/{total} controls)",
            'system'
        )

        return {
            'incident_id': incident_id,
            'incident_type': incident_type,
            'controls_assessed': total,
            'controls_compliant': compliant_count,
            'compliance_score': round(score, 1),
            'assessments': assessments,
            'checked_at': datetime.now().isoformat(),
        }

    def _assess_control(self, incident, control):
        """assess a single control for an incident"""
        control_id = control['control_id']
        status = 'compliant'  # optimistic default
        notes = ''

        # simplified assessment logic based on incident data
        # in real world this would be more comprehensive

        if control_id == 'A.5.25':
            # did we properly assess the event?
            if incident.get('severity'):
                status = 'compliant'
                notes = 'Event assessed and severity assigned'
            else:
                status = 'non_compliant'
                notes = 'Event not properly assessed'

        elif control_id == 'A.5.26':
            # did we respond?
            if incident['status'] in ['investigating', 'contained', 'resolved']:
                status = 'compliant'
                notes = 'Response initiated'
            else:
                status = 'pending'
                notes = 'Response pending'

        elif control_id == 'A.5.28':
            # evidence collection - check if logs are linked
            if incident.get('related_logs'):
                status = 'compliant'
                notes = 'Evidence (logs) collected and linked'
            else:
                status = 'pending'
                notes = 'No evidence linked yet'

        elif control_id in ['A.5.15', 'A.5.16', 'A.5.17']:
            # access control related - check if account actions taken
            if incident['status'] in ['contained', 'resolved']:
                status = 'compliant'
                notes = 'Access controls applied'
            else:
                status = 'pending'
                notes = 'Access controls pending review'

        elif control_id in ['A.8.15', 'A.8.16']:
            # logging and monitoring - always compliant if incident was detected
            status = 'compliant'
            notes = 'Incident detected through monitoring (control effective)'

        elif control_id == 'A.8.20':
            # network security
            if incident.get('incident_type') == 'api_abuse':
                status = 'pending'
                notes = 'Network controls under review'
            else:
                status = 'compliant'
                notes = 'Network controls in place'

        else:
            status = 'pending'
            notes = 'Requires manual assessment'

        return {
            'control_id': control_id,
            'control_name': control['name'],
            'category': control['category'],
            'status': status,
            'notes': notes,
        }

    def get_control_summary(self):
        """get summary of all controls and their status across incidents"""
        checks = get_compliance_checks(framework='iso27001')

        summary = {}
        for ctrl_id, ctrl in self.controls.items():
            ctrl_checks = [c for c in checks if c['control_id'] == ctrl_id]

            compliant = sum(1 for c in ctrl_checks if c['status'] == 'compliant')
            total = len(ctrl_checks)

            summary[ctrl_id] = {
                'name': ctrl['name'],
                'category': ctrl['category'],
                'total_checks': total,
                'compliant': compliant,
                'compliance_rate': (compliant / total * 100) if total > 0 else None,
            }

        return summary

    def generate_report_data(self):
        """generate data for iso 27001 compliance report"""
        all_incidents = get_incidents(limit=100)
        all_checks = get_compliance_checks(framework='iso27001')

        # group by control
        by_control = {}
        for check in all_checks:
            cid = check['control_id']
            if cid not in by_control:
                by_control[cid] = {
                    'control': self.controls.get(cid, {}),
                    'checks': [],
                }
            by_control[cid]['checks'].append(check)

        # calculate stats
        total_checks = len(all_checks)
        compliant = sum(1 for c in all_checks if c['status'] == 'compliant')
        non_compliant = sum(1 for c in all_checks if c['status'] == 'non_compliant')
        pending = sum(1 for c in all_checks if c['status'] == 'pending')

        return {
            'generated_at': datetime.now().isoformat(),
            'total_incidents': len(all_incidents),
            'total_checks': total_checks,
            'compliant': compliant,
            'non_compliant': non_compliant,
            'pending': pending,
            'overall_compliance_rate': (compliant / total_checks * 100) if total_checks > 0 else 0,
            'by_control': by_control,
        }


# singleton
_mapper = None

def get_iso_mapper():
    global _mapper
    if _mapper is None:
        _mapper = ISO27001Mapper()
    return _mapper


if __name__ == "__main__":
    mapper = get_iso_mapper()

    print("ISO 27001 Controls for Incident Management:")
    print("-" * 50)

    for ctrl_id, ctrl in ISO_CONTROLS.items():
        print(f"\n{ctrl_id}: {ctrl['name']}")
        print(f"  Category: {ctrl['category']}")
        print(f"  {ctrl['description']}")
