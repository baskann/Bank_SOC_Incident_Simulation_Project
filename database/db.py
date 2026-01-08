import sqlite3
import os
import json
from datetime import datetime
from contextlib import contextmanager

import sys
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from config import DB_PATH

@contextmanager
def get_connection():
    """get db connection with auto-commit and close"""
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()

def init_db():
    """create tables if they don't exist"""
    schema_path = os.path.join(os.path.dirname(__file__), "schema.sql")

    # make sure db directory exists
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)

    with open(schema_path, 'r') as f:
        schema = f.read()

    with get_connection() as conn:
        conn.executescript(schema)

    # print("db initialized")  # uncomment for debug

# ---- log operations ----

def insert_log(log_type, severity, source, raw_data, timestamp=None):
    """insert a new log entry"""
    if timestamp is None:
        timestamp = datetime.now().isoformat()

    with get_connection() as conn:
        cursor = conn.execute(
            """INSERT INTO logs (timestamp, log_type, severity, source, raw_data)
               VALUES (?, ?, ?, ?, ?)""",
            (timestamp, log_type, severity, source, json.dumps(raw_data))
        )
        return cursor.lastrowid

def get_logs(log_type=None, limit=100, offset=0, start_time=None, end_time=None):
    """fetch logs with optional filters"""
    query = "SELECT * FROM logs WHERE 1=1"
    params = []

    if log_type:
        query += " AND log_type = ?"
        params.append(log_type)

    if start_time:
        query += " AND timestamp >= ?"
        params.append(start_time)

    if end_time:
        query += " AND timestamp <= ?"
        params.append(end_time)

    query += " ORDER BY timestamp DESC LIMIT ? OFFSET ?"
    params.extend([limit, offset])

    with get_connection() as conn:
        rows = conn.execute(query, params).fetchall()
        return [dict(row) for row in rows]

def get_log_count(log_type=None):
    """count logs, optionally by type"""
    query = "SELECT COUNT(*) as cnt FROM logs"
    params = []

    if log_type:
        query += " WHERE log_type = ?"
        params.append(log_type)

    with get_connection() as conn:
        row = conn.execute(query, params).fetchone()
        return row['cnt']

# ---- incident operations ----

def create_incident(title, description, incident_type, severity, related_logs=None, kvkk_relevant=False):
    """create new incident"""
    now = datetime.now().isoformat()
    logs_str = ",".join(map(str, related_logs)) if related_logs else ""

    with get_connection() as conn:
        cursor = conn.execute(
            """INSERT INTO incidents
               (title, description, incident_type, severity, related_logs, kvkk_relevant, created_at, updated_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
            (title, description, incident_type, severity, logs_str, int(kvkk_relevant), now, now)
        )
        incident_id = cursor.lastrowid

        # add creation event to timeline
        conn.execute(
            """INSERT INTO timeline_events (incident_id, event_type, description, actor)
               VALUES (?, ?, ?, ?)""",
            (incident_id, "created", f"Incident created: {title}", "system")
        )

        return incident_id

def update_incident(incident_id, **kwargs):
    """update incident fields"""
    allowed = ['title', 'description', 'severity', 'status', 'assigned_to', 'notes', 'escalated']
    updates = {k: v for k, v in kwargs.items() if k in allowed}

    if not updates:
        return False

    updates['updated_at'] = datetime.now().isoformat()

    # handle resolved status
    if updates.get('status') == 'resolved':
        updates['resolved_at'] = updates['updated_at']

    set_clause = ", ".join(f"{k} = ?" for k in updates.keys())
    values = list(updates.values()) + [incident_id]

    with get_connection() as conn:
        conn.execute(f"UPDATE incidents SET {set_clause} WHERE id = ?", values)

        # log the update in timeline
        changes = ", ".join(f"{k}={v}" for k, v in kwargs.items() if k in allowed)
        conn.execute(
            """INSERT INTO timeline_events (incident_id, event_type, description, actor)
               VALUES (?, ?, ?, ?)""",
            (incident_id, "updated", f"Updated: {changes}", "analyst")
        )

    return True

def get_incidents(status=None, severity=None, limit=50):
    """fetch incidents with optional filters"""
    query = "SELECT * FROM incidents WHERE 1=1"
    params = []

    if status:
        query += " AND status = ?"
        params.append(status)

    if severity:
        query += " AND severity = ?"
        params.append(severity)

    query += " ORDER BY created_at DESC LIMIT ?"
    params.append(limit)

    with get_connection() as conn:
        rows = conn.execute(query, params).fetchall()
        return [dict(row) for row in rows]

def get_incident(incident_id):
    """get single incident by id"""
    with get_connection() as conn:
        row = conn.execute("SELECT * FROM incidents WHERE id = ?", (incident_id,)).fetchone()
        return dict(row) if row else None

def get_incident_count(status=None):
    """count incidents"""
    query = "SELECT COUNT(*) as cnt FROM incidents"
    params = []

    if status:
        query += " WHERE status = ?"
        params.append(status)

    with get_connection() as conn:
        return conn.execute(query, params).fetchone()['cnt']

# ---- alert operations ----

def create_alert(alert_type, message, triggered_by, incident_id=None):
    """create new alert"""
    with get_connection() as conn:
        cursor = conn.execute(
            """INSERT INTO alerts (incident_id, alert_type, message, triggered_by)
               VALUES (?, ?, ?, ?)""",
            (incident_id, alert_type, message, triggered_by)
        )
        return cursor.lastrowid

def get_alerts(acknowledged=None, limit=50):
    """fetch alerts"""
    query = "SELECT * FROM alerts WHERE 1=1"
    params = []

    if acknowledged is not None:
        query += " AND acknowledged = ?"
        params.append(int(acknowledged))

    query += " ORDER BY created_at DESC LIMIT ?"
    params.append(limit)

    with get_connection() as conn:
        rows = conn.execute(query, params).fetchall()
        return [dict(row) for row in rows]

def acknowledge_alert(alert_id):
    """mark alert as acknowledged"""
    with get_connection() as conn:
        conn.execute("UPDATE alerts SET acknowledged = 1 WHERE id = ?", (alert_id,))

# ---- playbook operations ----

def create_playbook_run(playbook_name, incident_id=None):
    """start a new playbook run"""
    with get_connection() as conn:
        cursor = conn.execute(
            """INSERT INTO playbook_runs (playbook_name, incident_id, steps_completed)
               VALUES (?, ?, ?)""",
            (playbook_name, incident_id, json.dumps([]))
        )
        return cursor.lastrowid

def update_playbook_run(run_id, status=None, steps_completed=None, result=None):
    """update playbook run progress"""
    updates = {}
    if status:
        updates['status'] = status
    if steps_completed is not None:
        updates['steps_completed'] = json.dumps(steps_completed)
    if result:
        updates['result'] = result
    if status in ('completed', 'failed'):
        updates['finished_at'] = datetime.now().isoformat()

    if not updates:
        return

    set_clause = ", ".join(f"{k} = ?" for k in updates.keys())
    values = list(updates.values()) + [run_id]

    with get_connection() as conn:
        conn.execute(f"UPDATE playbook_runs SET {set_clause} WHERE id = ?", values)

def get_playbook_runs(incident_id=None, limit=20):
    """get playbook run history"""
    query = "SELECT * FROM playbook_runs"
    params = []

    if incident_id:
        query += " WHERE incident_id = ?"
        params.append(incident_id)

    query += " ORDER BY started_at DESC LIMIT ?"
    params.append(limit)

    with get_connection() as conn:
        rows = conn.execute(query, params).fetchall()
        return [dict(row) for row in rows]

# ---- notification operations ----

def create_notification(notification_type, recipient, subject, body, incident_id=None):
    """log a notification"""
    with get_connection() as conn:
        cursor = conn.execute(
            """INSERT INTO notifications (notification_type, recipient, subject, body, incident_id)
               VALUES (?, ?, ?, ?, ?)""",
            (notification_type, recipient, subject, body, incident_id)
        )
        return cursor.lastrowid

def get_notifications(limit=50):
    """fetch notification history"""
    with get_connection() as conn:
        rows = conn.execute(
            "SELECT * FROM notifications ORDER BY sent_at DESC LIMIT ?",
            (limit,)
        ).fetchall()
        return [dict(row) for row in rows]

# ---- compliance operations ----

def create_compliance_check(incident_id, framework, control_id, status="pending", notes=None):
    """record a compliance check"""
    with get_connection() as conn:
        cursor = conn.execute(
            """INSERT INTO compliance_checks (incident_id, framework, control_id, status, notes)
               VALUES (?, ?, ?, ?, ?)""",
            (incident_id, framework, control_id, status, notes)
        )
        return cursor.lastrowid

def get_compliance_checks(incident_id=None, framework=None):
    """fetch compliance checks"""
    query = "SELECT * FROM compliance_checks WHERE 1=1"
    params = []

    if incident_id:
        query += " AND incident_id = ?"
        params.append(incident_id)

    if framework:
        query += " AND framework = ?"
        params.append(framework)

    query += " ORDER BY checked_at DESC"

    with get_connection() as conn:
        rows = conn.execute(query, params).fetchall()
        return [dict(row) for row in rows]

# ---- timeline operations ----

def add_timeline_event(incident_id, event_type, description, actor="system"):
    """add event to incident timeline"""
    with get_connection() as conn:
        conn.execute(
            """INSERT INTO timeline_events (incident_id, event_type, description, actor)
               VALUES (?, ?, ?, ?)""",
            (incident_id, event_type, description, actor)
        )

def get_timeline(incident_id):
    """get incident timeline"""
    with get_connection() as conn:
        rows = conn.execute(
            """SELECT * FROM timeline_events WHERE incident_id = ? ORDER BY created_at ASC""",
            (incident_id,)
        ).fetchall()
        return [dict(row) for row in rows]

# ---- stats for dashboard ----

def get_stats():
    """get summary stats for dashboard"""
    with get_connection() as conn:
        stats = {}

        # log counts by type
        rows = conn.execute(
            "SELECT log_type, COUNT(*) as cnt FROM logs GROUP BY log_type"
        ).fetchall()
        stats['logs_by_type'] = {row['log_type']: row['cnt'] for row in rows}
        stats['total_logs'] = sum(stats['logs_by_type'].values())

        # incident counts by status
        rows = conn.execute(
            "SELECT status, COUNT(*) as cnt FROM incidents GROUP BY status"
        ).fetchall()
        stats['incidents_by_status'] = {row['status']: row['cnt'] for row in rows}
        stats['total_incidents'] = sum(stats['incidents_by_status'].values())

        # incident counts by severity
        rows = conn.execute(
            "SELECT severity, COUNT(*) as cnt FROM incidents GROUP BY severity"
        ).fetchall()
        stats['incidents_by_severity'] = {row['severity']: row['cnt'] for row in rows}

        # unacknowledged alerts
        stats['unack_alerts'] = conn.execute(
            "SELECT COUNT(*) as cnt FROM alerts WHERE acknowledged = 0"
        ).fetchone()['cnt']

        # recent activity (last 24h incidents)
        stats['recent_incidents'] = conn.execute(
            """SELECT COUNT(*) as cnt FROM incidents
               WHERE datetime(created_at) > datetime('now', '-1 day')"""
        ).fetchone()['cnt']

        return stats


# init on import
if __name__ == "__main__":
    init_db()
    print("Database initialized successfully")
