"""
notification manager - simulates email and slack notifications
"""
import sys
import os
from datetime import datetime
import json

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from database.db import (
    create_notification, get_notifications,
    get_incident, add_timeline_event
)
from config import EMAIL_ENABLED, SLACK_ENABLED, NOTIFICATION_COOLDOWN


# simulated recipients
EMAIL_RECIPIENTS = {
    'security_team': 'security-team@bank.local',
    'security_lead': 'security-lead@bank.local',
    'soc_analysts': 'soc@bank.local',
    'compliance': 'compliance@bank.local',
    'ciso': 'ciso@bank.local',
}

SLACK_CHANNELS = {
    'security_alerts': '#security-alerts',
    'incident_response': '#incident-response',
    'soc': '#soc-operations',
}


class NotificationManager:
    def __init__(self):
        self.email_enabled = EMAIL_ENABLED
        self.slack_enabled = SLACK_ENABLED

    def send_email(self, recipient, subject, body, incident_id=None):
        """
        simulate sending email

        in production: use smtp or email api
        """
        if not self.email_enabled:
            return {'status': 'disabled', 'message': 'Email notifications disabled'}

        # resolve recipient if it's a group name
        to_address = EMAIL_RECIPIENTS.get(recipient, recipient)

        # create notification record
        notif_id = create_notification(
            notification_type='email',
            recipient=to_address,
            subject=subject,
            body=body,
            incident_id=incident_id
        )

        if incident_id:
            add_timeline_event(
                incident_id,
                'notification_sent',
                f"Email sent to {to_address}: {subject}",
                'system'
            )

        return {
            'status': 'sent',
            'notification_id': notif_id,
            'type': 'email',
            'recipient': to_address,
            'subject': subject,
            'timestamp': datetime.now().isoformat(),
        }

    def send_slack(self, channel, message, incident_id=None, attachments=None):
        """
        simulate sending slack message

        in production: use slack webhook or api
        """
        if not self.slack_enabled:
            return {'status': 'disabled', 'message': 'Slack notifications disabled'}

        # resolve channel name
        channel_name = SLACK_CHANNELS.get(channel, channel)

        # build slack-like payload
        payload = {
            'channel': channel_name,
            'text': message,
            'attachments': attachments or [],
            'timestamp': datetime.now().isoformat(),
        }

        notif_id = create_notification(
            notification_type='slack',
            recipient=channel_name,
            subject=None,
            body=json.dumps(payload),
            incident_id=incident_id
        )

        if incident_id:
            add_timeline_event(
                incident_id,
                'notification_sent',
                f"Slack message sent to {channel_name}",
                'system'
            )

        return {
            'status': 'sent',
            'notification_id': notif_id,
            'type': 'slack',
            'channel': channel_name,
            'timestamp': datetime.now().isoformat(),
        }

    def notify_incident(self, incident_id, channels=None):
        """
        send notifications for an incident

        channels: list of notification channels to use
        defaults to both email and slack
        """
        incident = get_incident(incident_id)
        if not incident:
            return {'error': 'Incident not found'}

        if channels is None:
            channels = ['email', 'slack']

        results = []

        # build notification content
        severity = incident['severity'].upper()
        title = incident['title']
        desc = incident.get('description', 'No description')

        email_subject = f"[{severity}] Security Incident: {title}"
        email_body = f"""
Security Incident Alert
=======================

Severity: {severity}
Title: {title}
Status: {incident['status']}
Created: {incident['created_at']}

Description:
{desc}

---
This is an automated alert from Bank SOC.
Incident ID: {incident_id}
        """.strip()

        slack_message = f":rotating_light: *{severity} Security Incident*\n*{title}*\nStatus: {incident['status']}"

        slack_attachments = [{
            'color': 'danger' if severity in ['CRITICAL', 'HIGH'] else 'warning',
            'fields': [
                {'title': 'Incident ID', 'value': str(incident_id), 'short': True},
                {'title': 'Type', 'value': incident.get('incident_type', 'unknown'), 'short': True},
                {'title': 'Description', 'value': desc[:200], 'short': False},
            ]
        }]

        if 'email' in channels:
            # determine recipient based on severity
            if severity in ['CRITICAL']:
                recipient = 'ciso'
            elif severity in ['HIGH']:
                recipient = 'security_lead'
            else:
                recipient = 'security_team'

            result = self.send_email(
                recipient=recipient,
                subject=email_subject,
                body=email_body,
                incident_id=incident_id
            )
            results.append(result)

        if 'slack' in channels:
            # critical goes to incident_response, others to alerts
            channel = 'incident_response' if severity == 'CRITICAL' else 'security_alerts'

            result = self.send_slack(
                channel=channel,
                message=slack_message,
                incident_id=incident_id,
                attachments=slack_attachments
            )
            results.append(result)

        return results

    def notify_escalation(self, incident_id, targets, reason=''):
        """send escalation notifications"""
        incident = get_incident(incident_id)
        if not incident:
            return {'error': 'Incident not found'}

        results = []
        severity = incident['severity'].upper()
        title = incident['title']

        for target in targets:
            email_subject = f"[ESCALATION] {severity} Incident Requires Attention"
            email_body = f"""
Incident Escalation Alert
=========================

This incident has been escalated to you.

Severity: {severity}
Title: {title}
Reason: {reason or 'Time threshold exceeded'}

Please review immediately.

Incident ID: {incident_id}
            """.strip()

            result = self.send_email(
                recipient=target,
                subject=email_subject,
                body=email_body,
                incident_id=incident_id
            )
            results.append(result)

        # also send to slack
        slack_msg = f":warning: *ESCALATION* - Incident #{incident_id} escalated to: {', '.join(targets)}"
        self.send_slack('incident_response', slack_msg, incident_id)

        return results

    def get_notification_history(self, limit=50, notification_type=None):
        """get recent notifications"""
        notifs = get_notifications(limit=limit)

        if notification_type:
            notifs = [n for n in notifs if n['notification_type'] == notification_type]

        return notifs

    def get_notification_stats(self):
        """get notification statistics"""
        notifs = get_notifications(limit=1000)

        stats = {
            'total': len(notifs),
            'by_type': {},
            'recent_24h': 0,
        }

        # count by type
        for n in notifs:
            ntype = n['notification_type']
            stats['by_type'][ntype] = stats['by_type'].get(ntype, 0) + 1

        # count recent
        cutoff = datetime.now().replace(hour=0, minute=0, second=0)
        for n in notifs:
            try:
                sent = datetime.fromisoformat(n['sent_at'])
                if sent >= cutoff:
                    stats['recent_24h'] += 1
            except:
                pass

        return stats


# singleton
_manager = None

def get_notification_manager():
    global _manager
    if _manager is None:
        _manager = NotificationManager()
    return _manager


if __name__ == "__main__":
    manager = get_notification_manager()

    print("Notification system status:")
    print(f"  Email enabled: {manager.email_enabled}")
    print(f"  Slack enabled: {manager.slack_enabled}")

    print("\nEmail recipients:")
    for name, addr in EMAIL_RECIPIENTS.items():
        print(f"  {name}: {addr}")

    print("\nSlack channels:")
    for name, channel in SLACK_CHANNELS.items():
        print(f"  {name}: {channel}")
