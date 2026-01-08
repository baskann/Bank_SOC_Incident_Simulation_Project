import os

# paths
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "database", "soc_simulation.db")

# detection thresholds
ATM_FAILED_ATTEMPTS_THRESHOLD = 3
ATM_TIME_WINDOW = 300  # seconds (5 min)

API_REQUEST_THRESHOLD = 100  # requests per minute
API_TIME_WINDOW = 60

IAM_LOCATION_CHANGE_WINDOW = 1800  # 30 min for impossible travel

# severity levels
SEVERITY_CRITICAL = "critical"
SEVERITY_HIGH = "high"
SEVERITY_MEDIUM = "medium"
SEVERITY_LOW = "low"

# incident status
STATUS_OPEN = "open"
STATUS_INVESTIGATING = "investigating"
STATUS_CONTAINED = "contained"
STATUS_RESOLVED = "resolved"

# notification settings
EMAIL_ENABLED = True
SLACK_ENABLED = True
NOTIFICATION_COOLDOWN = 300  # don't spam, wait 5 min between same alerts

# compliance
KVKK_NOTIFICATION_DEADLINE = 72  # hours to notify authority
ISO27001_CONTROLS = {
    "A.16.1.1": "Responsibilities and procedures",
    "A.16.1.2": "Reporting information security events",
    "A.16.1.4": "Assessment of information security events",
    "A.16.1.5": "Response to information security incidents",
    "A.16.1.6": "Learning from information security incidents",
}

# ui settings
PAGE_TITLE = "Bank SOC Simulation"
REFRESH_INTERVAL = 5  # seconds for auto-refresh on dashboard
