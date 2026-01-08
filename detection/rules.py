"""
detection rules for soc incidents
each rule returns (triggered: bool, details: dict)
"""
import json
from datetime import datetime, timedelta
from collections import defaultdict

import sys
import os
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from config import (
    ATM_FAILED_ATTEMPTS_THRESHOLD, ATM_TIME_WINDOW,
    API_REQUEST_THRESHOLD, API_TIME_WINDOW,
    IAM_LOCATION_CHANGE_WINDOW,
    SEVERITY_CRITICAL, SEVERITY_HIGH, SEVERITY_MEDIUM
)


def check_atm_brute_force(logs):
    """
    detect multiple failed pin attempts from same card

    rule: 3+ failed attempts within 5 minute window
    """
    triggered_cards = []

    # group logs by card_id
    by_card = defaultdict(list)
    for log in logs:
        data = json.loads(log['raw_data']) if isinstance(log['raw_data'], str) else log['raw_data']
        if data.get('attempt_type') == 'failed_pin':
            by_card[data['card_id']].append(log)

    for card_id, card_logs in by_card.items():
        if len(card_logs) < ATM_FAILED_ATTEMPTS_THRESHOLD:
            continue

        # sort by timestamp
        card_logs.sort(key=lambda x: x['timestamp'])

        # sliding window check
        for i in range(len(card_logs) - ATM_FAILED_ATTEMPTS_THRESHOLD + 1):
            window_logs = card_logs[i:i + ATM_FAILED_ATTEMPTS_THRESHOLD]

            first_ts = datetime.fromisoformat(window_logs[0]['timestamp'])
            last_ts = datetime.fromisoformat(window_logs[-1]['timestamp'])

            if (last_ts - first_ts).total_seconds() <= ATM_TIME_WINDOW:
                data = json.loads(window_logs[0]['raw_data']) if isinstance(window_logs[0]['raw_data'], str) else window_logs[0]['raw_data']

                triggered_cards.append({
                    'card_id': card_id,
                    'atm_id': data.get('atm_id'),
                    'location': data.get('location'),
                    'attempt_count': len(window_logs),
                    'first_attempt': window_logs[0]['timestamp'],
                    'last_attempt': window_logs[-1]['timestamp'],
                    'related_log_ids': [l['id'] for l in window_logs],
                    'severity': SEVERITY_HIGH,
                })
                break  # one trigger per card is enough

    return len(triggered_cards) > 0, triggered_cards


def check_api_abuse(logs):
    """
    detect excessive api requests from single ip

    rule: 100+ requests per minute from same ip
    """
    triggered_ips = []

    # group by ip
    by_ip = defaultdict(list)
    for log in logs:
        data = json.loads(log['raw_data']) if isinstance(log['raw_data'], str) else log['raw_data']
        by_ip[data['ip']].append(log)

    for ip, ip_logs in by_ip.items():
        if len(ip_logs) < API_REQUEST_THRESHOLD:
            continue

        # sort and check per-minute windows
        ip_logs.sort(key=lambda x: x['timestamp'])

        # bucket by minute
        minute_buckets = defaultdict(list)
        for log in ip_logs:
            ts = datetime.fromisoformat(log['timestamp'])
            bucket_key = ts.strftime('%Y-%m-%d %H:%M')
            minute_buckets[bucket_key].append(log)

        for bucket_key, bucket_logs in minute_buckets.items():
            if len(bucket_logs) >= API_REQUEST_THRESHOLD:
                # check response codes - lots of 4xx is more suspicious
                data_list = [json.loads(l['raw_data']) if isinstance(l['raw_data'], str) else l['raw_data'] for l in bucket_logs]
                error_count = sum(1 for d in data_list if d.get('response_code', 200) >= 400)
                error_rate = error_count / len(bucket_logs)

                # higher severity if many errors (likely attack)
                sev = SEVERITY_CRITICAL if error_rate > 0.5 else SEVERITY_HIGH

                triggered_ips.append({
                    'ip': ip,
                    'request_count': len(bucket_logs),
                    'time_bucket': bucket_key,
                    'error_rate': round(error_rate, 2),
                    'top_endpoints': list(set(d.get('endpoint') for d in data_list))[:5],
                    'related_log_ids': [l['id'] for l in bucket_logs[:20]],  # cap at 20
                    'severity': sev,
                })
                break

    return len(triggered_ips) > 0, triggered_ips


def check_impossible_travel(logs):
    """
    detect login from different countries within short time

    rule: same user logs in from different country within 30 min
    (physically impossible unless account compromised)
    """
    triggered_users = []

    # group by user
    by_user = defaultdict(list)
    for log in logs:
        data = json.loads(log['raw_data']) if isinstance(log['raw_data'], str) else log['raw_data']
        if data.get('event_type') == 'login' and data.get('success'):
            by_user[data['user_id']].append(log)

    for user_id, user_logs in by_user.items():
        if len(user_logs) < 2:
            continue

        user_logs.sort(key=lambda x: x['timestamp'])

        # check pairs of logins
        for i in range(len(user_logs) - 1):
            log1 = user_logs[i]
            log2 = user_logs[i + 1]

            data1 = json.loads(log1['raw_data']) if isinstance(log1['raw_data'], str) else log1['raw_data']
            data2 = json.loads(log2['raw_data']) if isinstance(log2['raw_data'], str) else log2['raw_data']

            country1 = data1.get('country', 'Unknown')
            country2 = data2.get('country', 'Unknown')

            if country1 == country2:
                continue

            ts1 = datetime.fromisoformat(log1['timestamp'])
            ts2 = datetime.fromisoformat(log2['timestamp'])
            time_diff = (ts2 - ts1).total_seconds()

            if time_diff <= IAM_LOCATION_CHANGE_WINDOW:
                # this is suspicious - can't travel that fast
                sev = SEVERITY_CRITICAL if data2.get('role') == 'admin' else SEVERITY_HIGH

                triggered_users.append({
                    'user_id': user_id,
                    'first_login': {
                        'country': country1,
                        'location': data1.get('location'),
                        'timestamp': log1['timestamp'],
                        'ip': data1.get('ip'),
                    },
                    'second_login': {
                        'country': country2,
                        'location': data2.get('location'),
                        'timestamp': log2['timestamp'],
                        'ip': data2.get('ip'),
                        'device': data2.get('device'),
                        'mfa_used': data2.get('mfa_used'),
                    },
                    'time_diff_minutes': round(time_diff / 60, 1),
                    'user_role': data2.get('role'),
                    'related_log_ids': [log1['id'], log2['id']],
                    'severity': sev,
                })
                break

    return len(triggered_users) > 0, triggered_users


def check_no_mfa_admin_login(logs):
    """
    detect admin/privileged login without mfa

    not as severe as impossible travel but worth flagging
    """
    triggered = []

    for log in logs:
        data = json.loads(log['raw_data']) if isinstance(log['raw_data'], str) else log['raw_data']

        if data.get('event_type') != 'login':
            continue
        if not data.get('success'):
            continue
        if data.get('role') not in ['admin', 'manager']:
            continue
        if data.get('mfa_used', True):  # default to true if not specified
            continue

        triggered.append({
            'user_id': data.get('user_id'),
            'role': data.get('role'),
            'location': data.get('location'),
            'country': data.get('country'),
            'device': data.get('device'),
            'timestamp': log['timestamp'],
            'related_log_ids': [log['id']],
            'severity': SEVERITY_MEDIUM,
        })

    return len(triggered) > 0, triggered


# all rules in one place
DETECTION_RULES = {
    'atm_brute_force': {
        'name': 'ATM Brute Force Detection',
        'description': 'Detects multiple failed PIN attempts on same card',
        'log_type': 'atm',
        'check_func': check_atm_brute_force,
        'incident_type': 'atm_bruteforce',
    },
    'api_abuse': {
        'name': 'API Abuse Detection',
        'description': 'Detects excessive API requests from single IP',
        'log_type': 'api',
        'check_func': check_api_abuse,
        'incident_type': 'api_abuse',
    },
    'impossible_travel': {
        'name': 'Impossible Travel Detection',
        'description': 'Detects logins from different countries in short time',
        'log_type': 'iam',
        'check_func': check_impossible_travel,
        'incident_type': 'account_compromise',
    },
    'no_mfa_admin': {
        'name': 'Admin Login Without MFA',
        'description': 'Detects privileged logins without multi-factor auth',
        'log_type': 'iam',
        'check_func': check_no_mfa_admin_login,
        'incident_type': 'policy_violation',
    },
}
