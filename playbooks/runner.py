"""
playbook runner - executes playbooks for incidents
"""
import sys
import os
import json
import re
from datetime import datetime

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from database.db import (
    get_incident, create_playbook_run, update_playbook_run,
    get_playbook_runs, add_timeline_event, update_incident
)
from playbooks.actions import (
    block_card, flag_atm, notify_cardholder,
    apply_rate_limit, block_ip, check_ip_reputation,
    suspend_account, reset_mfa, force_password_reset, revoke_sessions,
    notify_security_team, create_ticket
)
from config import STATUS_INVESTIGATING, STATUS_CONTAINED


# playbook definitions
PLAYBOOKS = {
    'atm_bruteforce': {
        'name': 'ATM Brute Force Response',
        'description': 'Respond to ATM brute force attempts',
        'incident_type': 'atm_bruteforce',
        'steps': [
            {'name': 'Block affected card', 'action': 'block_card', 'required': True},
            {'name': 'Flag ATM for review', 'action': 'flag_atm', 'required': True},
            {'name': 'Notify cardholder', 'action': 'notify_cardholder', 'required': False},
            {'name': 'Notify security team', 'action': 'notify_security_team', 'required': True},
            {'name': 'Create investigation ticket', 'action': 'create_ticket', 'required': False},
        ]
    },
    'api_abuse': {
        'name': 'API Abuse Response',
        'description': 'Respond to API abuse/attack',
        'incident_type': 'api_abuse',
        'steps': [
            {'name': 'Check IP reputation', 'action': 'check_ip_reputation', 'required': True},
            {'name': 'Apply rate limiting', 'action': 'apply_rate_limit', 'required': True},
            {'name': 'Block IP if malicious', 'action': 'block_ip', 'required': False},  # conditional
            {'name': 'Notify security team', 'action': 'notify_security_team', 'required': True},
        ]
    },
    'account_compromise': {
        'name': 'Account Compromise Response',
        'description': 'Respond to suspected account compromise',
        'incident_type': 'account_compromise',
        'steps': [
            {'name': 'Suspend compromised account', 'action': 'suspend_account', 'required': True},
            {'name': 'Revoke all sessions', 'action': 'revoke_sessions', 'required': True},
            {'name': 'Reset MFA', 'action': 'reset_mfa', 'required': True},
            {'name': 'Force password reset', 'action': 'force_password_reset', 'required': True},
            {'name': 'Notify security team', 'action': 'notify_security_team', 'required': True},
            {'name': 'Create ticket for investigation', 'action': 'create_ticket', 'required': True},
        ]
    },
    'policy_violation': {
        'name': 'Policy Violation Response',
        'description': 'Handle policy violations like missing MFA',
        'incident_type': 'policy_violation',
        'steps': [
            {'name': 'Reset MFA enrollment', 'action': 'reset_mfa', 'required': True},
            {'name': 'Notify security team', 'action': 'notify_security_team', 'required': True},
        ]
    },
}


class PlaybookRunner:
    def __init__(self):
        self.playbooks = PLAYBOOKS

    def get_playbook_for_incident(self, incident):
        """find matching playbook for incident type"""
        incident_type = incident.get('incident_type')
        for pb_id, pb in self.playbooks.items():
            if pb['incident_type'] == incident_type:
                return pb_id, pb
        return None, None

    def extract_params_from_incident(self, incident):
        """
        extract action parameters from incident description
        this is a bit hacky but works for our simulation
        """
        params = {}
        desc = incident.get('description', '')
        title = incident.get('title', '')

        # try to extract card_id
        if 'card' in title.lower() or 'atm' in incident.get('incident_type', ''):
            # look for pattern like ****-****-****-1234
            card_match = re.search(r'\*{4}-\*{4}-\*{4}-\d{4}', title)
            if card_match:
                params['card_id'] = card_match.group()

            # look for atm id
            atm_match = re.search(r'ATM-[A-Z]{3}-\d{3}', desc)
            if atm_match:
                params['atm_id'] = atm_match.group()

        # try to extract ip
        if 'ip' in title.lower() or 'api' in incident.get('incident_type', ''):
            ip_match = re.search(r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', title)
            if ip_match:
                params['ip'] = ip_match.group()

        # try to extract user_id
        if 'user' in title.lower() or 'account' in incident.get('incident_type', ''):
            user_match = re.search(r'(EMP|CUS)\d{5}', title)
            if user_match:
                params['user_id'] = user_match.group()

        return params

    def run_playbook(self, incident_id, playbook_id=None, skip_optional=False):
        """
        execute playbook for an incident

        returns run_id and results
        """
        incident = get_incident(incident_id)
        if not incident:
            return None, {'error': 'Incident not found'}

        # auto-select playbook if not specified
        if playbook_id is None:
            playbook_id, playbook = self.get_playbook_for_incident(incident)
        else:
            playbook = self.playbooks.get(playbook_id)

        if not playbook:
            return None, {'error': f'No playbook found for incident type: {incident.get("incident_type")}'}

        # create run record
        run_id = create_playbook_run(playbook_id, incident_id)

        # update incident status
        update_incident(incident_id, status=STATUS_INVESTIGATING)
        add_timeline_event(
            incident_id,
            'playbook_started',
            f"Playbook started: {playbook['name']}",
            'playbook'
        )

        # extract parameters from incident
        params = self.extract_params_from_incident(incident)

        results = {
            'playbook': playbook_id,
            'steps': [],
            'success': True,
        }

        completed_steps = []

        for i, step in enumerate(playbook['steps']):
            # skip optional if requested
            if skip_optional and not step['required']:
                results['steps'].append({
                    'name': step['name'],
                    'skipped': True,
                })
                continue

            action_name = step['action']
            step_result = self._execute_action(action_name, incident_id, params)

            results['steps'].append({
                'name': step['name'],
                'action': action_name,
                'result': step_result,
            })

            completed_steps.append(step['name'])

            # check for conditional logic (e.g., block ip only if malicious)
            if action_name == 'check_ip_reputation' and step_result.get('is_malicious'):
                # next block_ip step should definitely run
                pass
            elif action_name == 'check_ip_reputation' and not step_result.get('is_malicious'):
                # maybe skip block_ip
                skip_next_block = True

            # update progress
            update_playbook_run(run_id, steps_completed=completed_steps)

            if step_result.get('status') != 'success' and step['required']:
                results['success'] = False
                break

        # finalize
        final_status = 'completed' if results['success'] else 'failed'
        update_playbook_run(run_id, status=final_status, result=json.dumps(results))

        # update incident status if successful
        if results['success']:
            update_incident(incident_id, status=STATUS_CONTAINED)
            add_timeline_event(
                incident_id,
                'playbook_completed',
                f"Playbook completed: {playbook['name']}",
                'playbook'
            )

        return run_id, results

    def _execute_action(self, action_name, incident_id, params):
        """execute a single action by name"""
        action_map = {
            'block_card': lambda: block_card(params.get('card_id', 'UNKNOWN'), incident_id),
            'flag_atm': lambda: flag_atm(params.get('atm_id', 'UNKNOWN'), incident_id),
            'notify_cardholder': lambda: notify_cardholder(params.get('card_id', 'UNKNOWN'), incident_id),
            'apply_rate_limit': lambda: apply_rate_limit(params.get('ip', 'UNKNOWN'), incident_id),
            'block_ip': lambda: block_ip(params.get('ip', 'UNKNOWN'), incident_id),
            'check_ip_reputation': lambda: check_ip_reputation(params.get('ip', 'UNKNOWN'), incident_id),
            'suspend_account': lambda: suspend_account(params.get('user_id', 'UNKNOWN'), incident_id),
            'reset_mfa': lambda: reset_mfa(params.get('user_id', 'UNKNOWN'), incident_id),
            'force_password_reset': lambda: force_password_reset(params.get('user_id', 'UNKNOWN'), incident_id),
            'revoke_sessions': lambda: revoke_sessions(params.get('user_id', 'UNKNOWN'), incident_id),
            'notify_security_team': lambda: notify_security_team(
                f"Incident {incident_id}: {params}", incident_id
            ),
            'create_ticket': lambda: create_ticket(
                f"Security Incident #{incident_id}",
                f"Auto-created from playbook. Params: {params}",
                incident_id
            ),
        }

        action_func = action_map.get(action_name)
        if action_func:
            return action_func()
        return {'status': 'error', 'message': f'Unknown action: {action_name}'}

    def get_available_playbooks(self):
        """list all available playbooks"""
        return [
            {
                'id': pb_id,
                'name': pb['name'],
                'description': pb['description'],
                'incident_type': pb['incident_type'],
                'step_count': len(pb['steps']),
            }
            for pb_id, pb in self.playbooks.items()
        ]

    def get_run_history(self, incident_id=None, limit=20):
        """get playbook run history"""
        runs = get_playbook_runs(incident_id=incident_id, limit=limit)
        return runs


# singleton
_runner = None

def get_runner():
    global _runner
    if _runner is None:
        _runner = PlaybookRunner()
    return _runner


if __name__ == "__main__":
    runner = get_runner()

    print("Available playbooks:")
    for pb in runner.get_available_playbooks():
        print(f"  - {pb['name']} ({pb['step_count']} steps)")
