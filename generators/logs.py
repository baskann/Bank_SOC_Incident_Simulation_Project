import random
from datetime import datetime, timedelta
from faker import Faker

fake = Faker()

# common severity levels
SEVERITIES = ['debug', 'info', 'warning', 'error', 'critical']

def random_timestamp(hours_back=24):
    """generate a random timestamp within the last n hours"""
    now = datetime.now()
    delta = timedelta(seconds=random.randint(0, hours_back * 3600))
    return (now - delta).isoformat()

def weighted_severity():
    """most logs should be info/debug, fewer warnings, rare errors"""
    weights = [0.3, 0.4, 0.15, 0.1, 0.05]
    return random.choices(SEVERITIES, weights=weights)[0]

def generate_ip():
    """generate random ip, sometimes from suspicious ranges"""
    if random.random() < 0.1:
        # suspicious ip ranges (for simulation)
        prefixes = ['185.220.', '45.155.', '194.26.', '91.121.']
        return random.choice(prefixes) + str(random.randint(1, 254)) + '.' + str(random.randint(1, 254))
    return fake.ipv4()

def generate_user_id():
    """generate employee or customer id"""
    prefix = random.choice(['EMP', 'CUS'])
    return f"{prefix}{random.randint(10000, 99999)}"

def generate_card_id():
    """generate masked card number"""
    return f"****-****-****-{random.randint(1000, 9999)}"

def generate_atm_id():
    """generate atm identifier"""
    cities = ['IST', 'ANK', 'IZM', 'BUR', 'ANT']
    return f"ATM-{random.choice(cities)}-{random.randint(100, 999)}"

def generate_location():
    """generate random turkish city"""
    cities = [
        'Istanbul', 'Ankara', 'Izmir', 'Bursa', 'Antalya',
        'Adana', 'Konya', 'Gaziantep', 'Mersin', 'Kayseri'
    ]
    return random.choice(cities)

def generate_country():
    """generate country, mostly turkey but sometimes foreign"""
    if random.random() < 0.85:
        return 'Turkey'
    return fake.country()

def generate_device_info():
    """generate device/browser info"""
    devices = [
        'Windows 10 / Chrome 119',
        'Windows 11 / Edge 118',
        'macOS / Safari 17',
        'iOS 17 / Mobile Safari',
        'Android 14 / Chrome Mobile',
        'Linux / Firefox 119',
    ]
    return random.choice(devices)

def generate_endpoint():
    """generate api endpoint"""
    endpoints = [
        '/api/v1/accounts/balance',
        '/api/v1/accounts/transfer',
        '/api/v1/auth/login',
        '/api/v1/auth/verify-otp',
        '/api/v1/cards/list',
        '/api/v1/cards/block',
        '/api/v1/payments/send',
        '/api/v1/user/profile',
        '/api/v2/transactions/history',
        '/api/v2/notifications/settings',
    ]
    return random.choice(endpoints)

def generate_http_method():
    """generate http method with realistic distribution"""
    methods = ['GET', 'POST', 'PUT', 'DELETE']
    weights = [0.6, 0.3, 0.08, 0.02]
    return random.choices(methods, weights=weights)[0]

def generate_response_code():
    """generate http response code"""
    codes = [200, 201, 400, 401, 403, 404, 500, 502, 503]
    weights = [0.7, 0.1, 0.05, 0.05, 0.03, 0.03, 0.02, 0.01, 0.01]
    return random.choices(codes, weights=weights)[0]
