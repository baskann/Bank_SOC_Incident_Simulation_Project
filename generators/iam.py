import random
import sys
import os
from datetime import datetime, timedelta

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from generators.logs import (
    fake, random_timestamp, generate_user_id, generate_ip,
    generate_location, generate_country, generate_device_info
)
from database.db import insert_log

# employee roles for more realistic logs
ROLES = ['analyst', 'developer', 'manager', 'admin', 'support', 'teller']

def generate_iam_log(timestamp=None, user_id=None, event_type=None, success=None, location=None):
    """
    generate identity and access management log

    event_type can be: login, logout, mfa_verify, password_change, role_change, failed_login
    """
    if timestamp is None:
        timestamp = random_timestamp(hours_back=24)

    if user_id is None:
        user_id = f"EMP{random.randint(10000, 99999)}"  # employee id

    if event_type is None:
        types = ['login', 'logout', 'mfa_verify', 'password_change', 'failed_login']
        weights = [0.4, 0.3, 0.15, 0.05, 0.1]
        event_type = random.choices(types, weights=weights)[0]

    if success is None:
        if event_type == 'failed_login':
            success = False
        else:
            success = random.random() > 0.05

    if location is None:
        location = generate_location()

    country = generate_country()

    # severity based on event
    if event_type == 'failed_login':
        severity = 'warning'
    elif event_type in ['password_change', 'role_change']:
        severity = 'info'  # but worth noting
    else:
        severity = 'info'

    # check for impossible travel (will be caught by detection)
    log_data = {
        'user_id': user_id,
        'event_type': event_type,
        'success': success,
        'ip': generate_ip(),
        'location': location,
        'country': country,
        'device': generate_device_info(),
        'mfa_used': random.random() > 0.2 if event_type == 'login' else None,
        'role': random.choice(ROLES),
        'session_id': fake.uuid4()[:8] if event_type == 'login' else None,
    }

    log_id = insert_log(
        log_type='iam',
        severity=severity,
        source=user_id,
        raw_data=log_data,
        timestamp=timestamp
    )

    return log_id, log_data

def generate_account_compromise_scenario(user_id=None):
    """
    simulate suspicious account activity
    - login from unusual location
    - or login without mfa from privileged account
    - rapid location change (impossible travel)
    """
    if user_id is None:
        user_id = f"EMP{random.randint(10000, 20000)}"  # admin range

    base_time = datetime.now() - timedelta(minutes=random.randint(30, 60))
    logs = []

    # first, normal login from turkey
    ts1 = base_time.isoformat()
    log_id, log_data = generate_iam_log(
        timestamp=ts1,
        user_id=user_id,
        event_type='login',
        success=True,
        location='Istanbul'
    )
    log_data['log_id'] = log_id
    log_data['country'] = 'Turkey'
    logs.append(log_data)

    # then, suspicious login from different country within 30 min
    # this is "impossible travel"
    ts2 = (base_time + timedelta(minutes=random.randint(10, 25))).isoformat()

    foreign_locations = [
        ('Moscow', 'Russia'),
        ('Beijing', 'China'),
        ('Lagos', 'Nigeria'),
        ('Pyongyang', 'North Korea'),  # obviously suspicious
    ]
    loc, country = random.choice(foreign_locations)

    # insert directly to control all fields
    log_data2 = {
        'user_id': user_id,
        'event_type': 'login',
        'success': True,
        'ip': f"185.{random.randint(100,200)}.{random.randint(1,254)}.{random.randint(1,254)}",
        'location': loc,
        'country': country,
        'device': 'Unknown Device / Tor Browser',
        'mfa_used': False,  # no mfa is suspicious
        'role': 'admin',  # high privilege
        'session_id': fake.uuid4()[:8],
    }

    log_id2 = insert_log(
        log_type='iam',
        severity='warning',
        source=user_id,
        raw_data=log_data2,
        timestamp=ts2
    )

    log_data2['log_id'] = log_id2
    logs.append(log_data2)

    # maybe some sensitive actions after compromise
    ts3 = (base_time + timedelta(minutes=random.randint(26, 35))).isoformat()
    log_id3, log_data3 = generate_iam_log(
        timestamp=ts3,
        user_id=user_id,
        event_type='password_change',
        success=True
    )
    log_data3['log_id'] = log_id3
    log_data3['country'] = country  # still from foreign location
    logs.append(log_data3)

    return logs

def generate_normal_iam_traffic(count=50):
    """generate normal iam activity"""
    logs = []
    for _ in range(count):
        log_id, log_data = generate_iam_log()
        log_data['log_id'] = log_id
        logs.append(log_data)
    return logs


if __name__ == "__main__":
    from database.db import init_db
    init_db()

    print("Generating normal IAM traffic...")
    logs = generate_normal_iam_traffic(15)
    print(f"Generated {len(logs)} normal IAM logs")

    print("\nSimulating account compromise...")
    compromise_logs = generate_account_compromise_scenario()
    print(f"Generated {len(compromise_logs)} suspicious logs for user: {compromise_logs[0]['user_id']}")
    for log in compromise_logs:
        print(f"  - {log['event_type']} from {log.get('country', 'unknown')}")
