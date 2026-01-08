"""
main detection engine - runs rules against logs and creates incidents
"""
import sys
import os
from datetime import datetime, timedelta

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from detection.rules import DETECTION_RULES
from database.db import (
    get_logs, create_incident, create_alert,
    add_timeline_event, get_incidents
)
from config import SEVERITY_HIGH, SEVERITY_CRITICAL


class DetectionEngine:
    def __init__(self):
        self.rules = DETECTION_RULES
        self.last_run = None

    def run_detection(self, log_type=None, hours_back=1):
        """
        run all applicable rules against recent logs

        returns list of findings
        """
        findings = []
        start_time = (datetime.now() - timedelta(hours=hours_back)).isoformat()

        for rule_id, rule in self.rules.items():
            # skip if filtering by log type
            if log_type and rule['log_type'] != log_type:
                continue

            # get relevant logs
            logs = get_logs(
                log_type=rule['log_type'],
                limit=1000,
                start_time=start_time
            )

            if not logs:
                continue

            # run the check function
            triggered, details = rule['check_func'](logs)

            if triggered:
                for detail in details:
                    findings.append({
                        'rule_id': rule_id,
                        'rule_name': rule['name'],
                        'incident_type': rule['incident_type'],
                        'details': detail,
                    })

        self.last_run = datetime.now()
        return findings

    def process_findings(self, findings, auto_create_incidents=True):
        """
        process findings - create incidents and alerts

        returns created incident ids
        """
        created_incidents = []

        for finding in findings:
            detail = finding['details']
            rule_name = finding['rule_name']
            incident_type = finding['incident_type']

            # build incident title based on type
            if incident_type == 'atm_bruteforce':
                title = f"ATM Brute Force: {detail.get('card_id', 'unknown card')}"
                desc = (
                    f"Multiple failed PIN attempts detected.\n"
                    f"ATM: {detail.get('atm_id')}\n"
                    f"Location: {detail.get('location')}\n"
                    f"Attempts: {detail.get('attempt_count')}"
                )
                kvkk = True  # card data is personal

            elif incident_type == 'api_abuse':
                title = f"API Abuse from IP: {detail.get('ip', 'unknown')}"
                desc = (
                    f"Excessive requests detected.\n"
                    f"Requests: {detail.get('request_count')}\n"
                    f"Error rate: {detail.get('error_rate', 0) * 100:.0f}%\n"
                    f"Endpoints: {', '.join(detail.get('top_endpoints', []))}"
                )
                kvkk = False  # no personal data exposed

            elif incident_type == 'account_compromise':
                title = f"Possible Account Compromise: {detail.get('user_id', 'unknown')}"
                first = detail.get('first_login', {})
                second = detail.get('second_login', {})
                desc = (
                    f"Impossible travel detected.\n"
                    f"First login: {first.get('country')} at {first.get('timestamp')}\n"
                    f"Second login: {second.get('country')} at {second.get('timestamp')}\n"
                    f"Time difference: {detail.get('time_diff_minutes')} minutes\n"
                    f"MFA used: {second.get('mfa_used')}"
                )
                kvkk = True  # employee data

            elif incident_type == 'policy_violation':
                title = f"Policy Violation: {detail.get('user_id', 'unknown')} - No MFA"
                desc = (
                    f"Admin login without MFA.\n"
                    f"Role: {detail.get('role')}\n"
                    f"Location: {detail.get('location')}, {detail.get('country')}"
                )
                kvkk = True

            else:
                title = f"Security Alert: {rule_name}"
                desc = str(detail)
                kvkk = False

            severity = detail.get('severity', SEVERITY_HIGH)
            related_logs = detail.get('related_log_ids', [])

            if auto_create_incidents:
                # check for duplicate - don't create same incident twice
                # FIXME: this is a simple check, might need improvement
                existing = get_incidents(limit=10)
                is_duplicate = any(
                    inc['title'] == title and inc['status'] != 'resolved'
                    for inc in existing
                )

                if not is_duplicate:
                    incident_id = create_incident(
                        title=title,
                        description=desc,
                        incident_type=incident_type,
                        severity=severity,
                        related_logs=related_logs,
                        kvkk_relevant=kvkk
                    )

                    # create alert
                    create_alert(
                        alert_type=incident_type,
                        message=title,
                        triggered_by=finding['rule_id'],
                        incident_id=incident_id
                    )

                    created_incidents.append(incident_id)

        return created_incidents

    def run_and_process(self, log_type=None, hours_back=1):
        """convenience method to run detection and process all at once"""
        findings = self.run_detection(log_type=log_type, hours_back=hours_back)
        incident_ids = self.process_findings(findings)
        return {
            'findings_count': len(findings),
            'incidents_created': len(incident_ids),
            'incident_ids': incident_ids,
        }


# singleton instance
_engine = None

def get_engine():
    global _engine
    if _engine is None:
        _engine = DetectionEngine()
    return _engine


if __name__ == "__main__":
    from database.db import init_db
    init_db()

    engine = get_engine()

    print("Running detection engine...")
    result = engine.run_and_process(hours_back=24)

    print(f"Findings: {result['findings_count']}")
    print(f"Incidents created: {result['incidents_created']}")

    if result['incident_ids']:
        print(f"Incident IDs: {result['incident_ids']}")
