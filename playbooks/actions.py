"""
playbook actions - simulated response actions
these would connect to real systems in production
"""
import sys
import os
import time
import random
from datetime import datetime

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from database.db import add_timeline_event


def simulate_delay(min_sec=0.5, max_sec=2.0):
    """simulate action taking some time"""
    time.sleep(random.uniform(min_sec, max_sec))


# ---- ATM related actions ----

def block_card(card_id, incident_id=None, reason="suspicious activity"):
    """
    simulate blocking a card

    in real system: call card management api
    """
    simulate_delay(0.3, 0.8)

    result = {
        'action': 'block_card',
        'card_id': card_id,
        'status': 'success',
        'timestamp': datetime.now().isoformat(),
        'message': f"Card {card_id} blocked. Reason: {reason}",
    }

    if incident_id:
        add_timeline_event(
            incident_id,
            'playbook_action',
            f"Card blocked: {card_id}",
            'playbook'
        )

    # print(f"[SIM] Card {card_id} blocked")  # debug
    return result


def flag_atm(atm_id, incident_id=None, flag_type="review"):
    """
    flag atm for review or temporary lockdown

    flag_type: review, lockdown, maintenance
    """
    simulate_delay()

    result = {
        'action': 'flag_atm',
        'atm_id': atm_id,
        'flag_type': flag_type,
        'status': 'success',
        'timestamp': datetime.now().isoformat(),
        'message': f"ATM {atm_id} flagged for {flag_type}",
    }

    if incident_id:
        add_timeline_event(
            incident_id,
            'playbook_action',
            f"ATM flagged: {atm_id} ({flag_type})",
            'playbook'
        )

    return result


def notify_cardholder(card_id, incident_id=None, channel="sms"):
    """simulate notifying the cardholder about suspicious activity"""
    simulate_delay(0.5, 1.5)

    result = {
        'action': 'notify_cardholder',
        'card_id': card_id,
        'channel': channel,
        'status': 'success',
        'timestamp': datetime.now().isoformat(),
        'message': f"Cardholder notified via {channel}",
    }

    if incident_id:
        add_timeline_event(
            incident_id,
            'playbook_action',
            f"Cardholder notification sent ({channel})",
            'playbook'
        )

    return result


# ---- API related actions ----

def apply_rate_limit(ip, incident_id=None, limit=10):
    """
    apply rate limiting to ip

    in real system: update waf/api gateway rules
    """
    simulate_delay()

    result = {
        'action': 'apply_rate_limit',
        'ip': ip,
        'limit': f"{limit} req/min",
        'status': 'success',
        'timestamp': datetime.now().isoformat(),
        'message': f"Rate limit applied to {ip}: {limit} req/min",
    }

    if incident_id:
        add_timeline_event(
            incident_id,
            'playbook_action',
            f"Rate limit applied: {ip} ({limit}/min)",
            'playbook'
        )

    return result


def block_ip(ip, incident_id=None, duration_hours=24):
    """
    block ip at firewall/waf level

    in real system: update firewall rules
    """
    simulate_delay(0.3, 1.0)

    result = {
        'action': 'block_ip',
        'ip': ip,
        'duration': f"{duration_hours} hours",
        'status': 'success',
        'timestamp': datetime.now().isoformat(),
        'message': f"IP {ip} blocked for {duration_hours} hours",
    }

    if incident_id:
        add_timeline_event(
            incident_id,
            'playbook_action',
            f"IP blocked: {ip} ({duration_hours}h)",
            'playbook'
        )

    return result


def check_ip_reputation(ip, incident_id=None):
    """
    check ip against threat intelligence

    in real system: query virustotal, abuseipdb, etc
    """
    simulate_delay(1.0, 2.0)

    # simulate reputation check
    is_malicious = ip.startswith('185.') or ip.startswith('45.155')
    score = random.randint(70, 95) if is_malicious else random.randint(0, 30)

    result = {
        'action': 'check_ip_reputation',
        'ip': ip,
        'reputation_score': score,  # 0-100, higher is worse
        'is_malicious': score > 50,
        'categories': ['proxy', 'tor_exit'] if is_malicious else [],
        'status': 'success',
        'timestamp': datetime.now().isoformat(),
    }

    if incident_id:
        add_timeline_event(
            incident_id,
            'playbook_action',
            f"IP reputation checked: {ip} (score: {score})",
            'playbook'
        )

    return result


# ---- IAM related actions ----

def suspend_account(user_id, incident_id=None, reason="security review"):
    """
    suspend user account

    in real system: update IAM/AD
    """
    simulate_delay()

    result = {
        'action': 'suspend_account',
        'user_id': user_id,
        'reason': reason,
        'status': 'success',
        'timestamp': datetime.now().isoformat(),
        'message': f"Account {user_id} suspended: {reason}",
    }

    if incident_id:
        add_timeline_event(
            incident_id,
            'playbook_action',
            f"Account suspended: {user_id}",
            'playbook'
        )

    return result


def reset_mfa(user_id, incident_id=None):
    """
    reset mfa for user, forcing re-enrollment

    in real system: call identity provider api
    """
    simulate_delay(0.5, 1.5)

    result = {
        'action': 'reset_mfa',
        'user_id': user_id,
        'status': 'success',
        'timestamp': datetime.now().isoformat(),
        'message': f"MFA reset for {user_id}. Re-enrollment required.",
    }

    if incident_id:
        add_timeline_event(
            incident_id,
            'playbook_action',
            f"MFA reset: {user_id}",
            'playbook'
        )

    return result


def force_password_reset(user_id, incident_id=None):
    """force password reset on next login"""
    simulate_delay()

    result = {
        'action': 'force_password_reset',
        'user_id': user_id,
        'status': 'success',
        'timestamp': datetime.now().isoformat(),
        'message': f"Password reset required for {user_id}",
    }

    if incident_id:
        add_timeline_event(
            incident_id,
            'playbook_action',
            f"Password reset forced: {user_id}",
            'playbook'
        )

    return result


def revoke_sessions(user_id, incident_id=None):
    """revoke all active sessions for user"""
    simulate_delay(0.3, 0.8)

    result = {
        'action': 'revoke_sessions',
        'user_id': user_id,
        'sessions_revoked': random.randint(1, 5),  # simulated
        'status': 'success',
        'timestamp': datetime.now().isoformat(),
    }

    if incident_id:
        add_timeline_event(
            incident_id,
            'playbook_action',
            f"Sessions revoked: {user_id} ({result['sessions_revoked']} sessions)",
            'playbook'
        )

    return result


# ---- General actions ----

def notify_security_team(message, incident_id=None, channel="slack"):
    """send notification to security team"""
    simulate_delay(0.2, 0.5)

    result = {
        'action': 'notify_security_team',
        'channel': channel,
        'message': message,
        'status': 'success',
        'timestamp': datetime.now().isoformat(),
    }

    if incident_id:
        add_timeline_event(
            incident_id,
            'playbook_action',
            f"Security team notified via {channel}",
            'playbook'
        )

    return result


def create_ticket(title, description, incident_id=None, priority="high"):
    """
    create ticket in ticketing system

    in real system: jira, servicenow, etc
    """
    simulate_delay(0.5, 1.0)

    ticket_id = f"SEC-{random.randint(1000, 9999)}"

    result = {
        'action': 'create_ticket',
        'ticket_id': ticket_id,
        'title': title,
        'priority': priority,
        'status': 'success',
        'timestamp': datetime.now().isoformat(),
    }

    if incident_id:
        add_timeline_event(
            incident_id,
            'playbook_action',
            f"Ticket created: {ticket_id} ({priority})",
            'playbook'
        )

    return result
