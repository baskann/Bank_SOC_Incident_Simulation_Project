import random
import sys
import os
from datetime import datetime, timedelta

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from generators.logs import (
    fake, random_timestamp, generate_card_id,
    generate_atm_id, generate_location
)
from database.db import insert_log

def generate_atm_log(timestamp=None, card_id=None, atm_id=None, attempt_type=None):
    """
    generate a single atm transaction log

    attempt_type can be: withdrawal, balance_check, pin_change, failed_pin
    """
    if timestamp is None:
        timestamp = random_timestamp(hours_back=12)

    if card_id is None:
        card_id = generate_card_id()

    if atm_id is None:
        atm_id = generate_atm_id()

    if attempt_type is None:
        types = ['withdrawal', 'balance_check', 'pin_change', 'failed_pin']
        weights = [0.5, 0.35, 0.05, 0.1]
        attempt_type = random.choices(types, weights=weights)[0]

    # determine success/failure
    if attempt_type == 'failed_pin':
        success = False
        severity = 'warning'
    else:
        success = random.random() > 0.05  # 5% random failure
        severity = 'info' if success else 'warning'

    location = generate_location()

    # build log data
    log_data = {
        'card_id': card_id,
        'atm_id': atm_id,
        'location': location,
        'attempt_type': attempt_type,
        'success': success,
        'amount': random.randint(50, 2000) * 10 if attempt_type == 'withdrawal' else None,
        'remaining_attempts': random.randint(0, 2) if attempt_type == 'failed_pin' else 3,
    }

    log_id = insert_log(
        log_type='atm',
        severity=severity,
        source=atm_id,
        raw_data=log_data,
        timestamp=timestamp
    )

    return log_id, log_data

def generate_brute_force_scenario(card_id=None, atm_id=None, num_attempts=5):
    """
    simulate a brute force attack on a card
    generates multiple failed pin attempts in quick succession
    """
    if card_id is None:
        card_id = generate_card_id()

    if atm_id is None:
        atm_id = generate_atm_id()

    base_time = datetime.now() - timedelta(minutes=random.randint(5, 30))
    logs = []

    for i in range(num_attempts):
        # attempts happen within 1-2 minutes of each other
        ts = (base_time + timedelta(seconds=random.randint(30, 120) * i)).isoformat()

        log_id, log_data = generate_atm_log(
            timestamp=ts,
            card_id=card_id,
            atm_id=atm_id,
            attempt_type='failed_pin'
        )

        log_data['log_id'] = log_id
        logs.append(log_data)

    return logs

def generate_normal_atm_traffic(count=50):
    """generate a batch of normal atm logs"""
    logs = []
    for _ in range(count):
        log_id, log_data = generate_atm_log()
        log_data['log_id'] = log_id
        logs.append(log_data)
    return logs


if __name__ == "__main__":
    # quick test
    from database.db import init_db
    init_db()

    print("Generating normal ATM traffic...")
    logs = generate_normal_atm_traffic(10)
    print(f"Generated {len(logs)} normal logs")

    print("\nSimulating brute force attack...")
    attack_logs = generate_brute_force_scenario(num_attempts=5)
    print(f"Generated {len(attack_logs)} attack logs")
