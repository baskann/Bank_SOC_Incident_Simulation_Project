import random
import sys
import os
from datetime import datetime, timedelta

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from generators.logs import (
    random_timestamp, generate_ip, generate_endpoint,
    generate_http_method, generate_response_code, generate_user_id
)
from database.db import insert_log

def generate_api_log(timestamp=None, ip=None, endpoint=None, method=None, response_code=None):
    """
    generate a single api gateway log
    """
    if timestamp is None:
        timestamp = random_timestamp(hours_back=6)

    if ip is None:
        ip = generate_ip()

    if endpoint is None:
        endpoint = generate_endpoint()

    if method is None:
        method = generate_http_method()

    if response_code is None:
        response_code = generate_response_code()

    # determine severity based on response code
    if response_code >= 500:
        severity = 'error'
    elif response_code >= 400:
        severity = 'warning'
    else:
        severity = 'info'

    # simulate response time (ms)
    if response_code >= 500:
        response_time = random.randint(5000, 30000)  # slow when errors
    else:
        response_time = random.randint(50, 500)

    log_data = {
        'ip': ip,
        'endpoint': endpoint,
        'method': method,
        'response_code': response_code,
        'response_time_ms': response_time,
        'user_agent': 'Mozilla/5.0 (compatible; BankApp/2.1)',
        'user_id': generate_user_id() if random.random() > 0.3 else None,  # sometimes anonymous
        'request_size': random.randint(100, 5000),
        'response_size': random.randint(200, 50000),
    }

    log_id = insert_log(
        log_type='api',
        severity=severity,
        source=ip,
        raw_data=log_data,
        timestamp=timestamp
    )

    return log_id, log_data

def generate_api_abuse_scenario(ip=None, num_requests=150, time_window_seconds=60):
    """
    simulate api abuse - lots of requests from single ip
    this could be scraping, credential stuffing, or dos attempt
    """
    if ip is None:
        # use a suspicious looking ip
        ip = f"185.220.{random.randint(100, 200)}.{random.randint(1, 254)}"

    base_time = datetime.now() - timedelta(minutes=random.randint(5, 20))
    logs = []

    # target specific endpoints (like login or sensitive data)
    target_endpoints = [
        '/api/v1/auth/login',
        '/api/v1/accounts/balance',
        '/api/v1/user/profile',
    ]

    for i in range(num_requests):
        # spread requests across the time window
        offset = random.uniform(0, time_window_seconds)
        ts = (base_time + timedelta(seconds=offset)).isoformat()

        # mix of response codes - some succeed, some fail
        if random.random() < 0.7:
            code = random.choice([401, 403, 429])  # mostly auth failures
        else:
            code = 200

        log_id, log_data = generate_api_log(
            timestamp=ts,
            ip=ip,
            endpoint=random.choice(target_endpoints),
            method='POST' if '/auth/' in target_endpoints[0] else 'GET',
            response_code=code
        )

        log_data['log_id'] = log_id
        logs.append(log_data)

    return logs

def generate_normal_api_traffic(count=100):
    """generate normal api traffic"""
    logs = []
    for _ in range(count):
        log_id, log_data = generate_api_log()
        log_data['log_id'] = log_id
        logs.append(log_data)
    return logs


if __name__ == "__main__":
    from database.db import init_db
    init_db()

    print("Generating normal API traffic...")
    logs = generate_normal_api_traffic(20)
    print(f"Generated {len(logs)} normal API logs")

    print("\nSimulating API abuse...")
    abuse_logs = generate_api_abuse_scenario(num_requests=50)
    print(f"Generated {len(abuse_logs)} abuse logs from IP: {abuse_logs[0]['ip']}")
