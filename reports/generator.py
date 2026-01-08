"""
report generator - creates pdf and excel reports
"""
import sys
import os
from datetime import datetime, timedelta
import io
import json

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from database.db import (
    get_incidents, get_incident, get_logs, get_stats,
    get_alerts, get_timeline, get_compliance_checks
)

# optional imports - graceful fallback
try:
    import pandas as pd
    PANDAS_AVAILABLE = True
except ImportError:
    PANDAS_AVAILABLE = False

try:
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
    from reportlab.lib.units import inch
    REPORTLAB_AVAILABLE = True
except ImportError:
    REPORTLAB_AVAILABLE = False


class ReportGenerator:
    def __init__(self):
        self.pandas_ok = PANDAS_AVAILABLE
        self.pdf_ok = REPORTLAB_AVAILABLE

    def generate_incident_summary(self, days=7):
        """
        generate incident summary data

        returns dict with summary stats
        """
        cutoff = (datetime.now() - timedelta(days=days)).isoformat()
        incidents = get_incidents(limit=500)

        # filter by date
        recent = [
            i for i in incidents
            if i['created_at'] >= cutoff
        ]

        # count by severity
        by_severity = {}
        for inc in recent:
            sev = inc['severity']
            by_severity[sev] = by_severity.get(sev, 0) + 1

        # count by status
        by_status = {}
        for inc in recent:
            status = inc['status']
            by_status[status] = by_status.get(status, 0) + 1

        # count by type
        by_type = {}
        for inc in recent:
            itype = inc['incident_type']
            by_type[itype] = by_type.get(itype, 0) + 1

        # calculate mttr for resolved
        resolved = [i for i in recent if i['status'] == 'resolved' and i.get('resolved_at')]
        mttr = None
        if resolved:
            total_hours = 0
            for inc in resolved:
                try:
                    created = datetime.fromisoformat(inc['created_at'])
                    resolved_at = datetime.fromisoformat(inc['resolved_at'])
                    total_hours += (resolved_at - created).total_seconds() / 3600
                except:
                    pass
            if resolved:
                mttr = round(total_hours / len(resolved), 2)

        return {
            'period_days': days,
            'generated_at': datetime.now().isoformat(),
            'total_incidents': len(recent),
            'by_severity': by_severity,
            'by_status': by_status,
            'by_type': by_type,
            'escalated': sum(1 for i in recent if i.get('escalated')),
            'kvkk_relevant': sum(1 for i in recent if i.get('kvkk_relevant')),
            'mttr_hours': mttr,
            'incidents': recent,
        }

    def generate_excel_report(self, days=7):
        """generate excel report with multiple sheets"""
        if not self.pandas_ok:
            return None, "pandas not installed"

        summary = self.generate_incident_summary(days)

        # create excel buffer
        buffer = io.BytesIO()

        with pd.ExcelWriter(buffer, engine='openpyxl') as writer:
            # summary sheet
            summary_data = {
                'Metric': ['Total Incidents', 'Escalated', 'KVKK Relevant', 'MTTR (hours)'],
                'Value': [
                    summary['total_incidents'],
                    summary['escalated'],
                    summary['kvkk_relevant'],
                    summary['mttr_hours'] or 'N/A'
                ]
            }
            pd.DataFrame(summary_data).to_excel(writer, sheet_name='Summary', index=False)

            # incidents sheet
            if summary['incidents']:
                inc_df = pd.DataFrame(summary['incidents'])
                # select columns
                cols = ['id', 'title', 'incident_type', 'severity', 'status', 'created_at', 'escalated']
                inc_df = inc_df[[c for c in cols if c in inc_df.columns]]
                inc_df.to_excel(writer, sheet_name='Incidents', index=False)

            # severity breakdown
            sev_data = [{'Severity': k, 'Count': v} for k, v in summary['by_severity'].items()]
            if sev_data:
                pd.DataFrame(sev_data).to_excel(writer, sheet_name='By Severity', index=False)

            # type breakdown
            type_data = [{'Type': k, 'Count': v} for k, v in summary['by_type'].items()]
            if type_data:
                pd.DataFrame(type_data).to_excel(writer, sheet_name='By Type', index=False)

            # logs summary
            logs = get_logs(limit=500)
            if logs:
                log_df = pd.DataFrame(logs)
                log_counts = log_df['log_type'].value_counts().reset_index()
                log_counts.columns = ['Log Type', 'Count']
                log_counts.to_excel(writer, sheet_name='Log Summary', index=False)

        buffer.seek(0)
        return buffer, None

    def generate_pdf_report(self, days=7):
        """generate pdf report"""
        if not self.pdf_ok:
            return None, "reportlab not installed"

        summary = self.generate_incident_summary(days)

        buffer = io.BytesIO()
        doc = SimpleDocTemplate(buffer, pagesize=A4, topMargin=0.5*inch, bottomMargin=0.5*inch)

        styles = getSampleStyleSheet()
        title_style = styles['Heading1']
        heading_style = styles['Heading2']
        normal_style = styles['Normal']

        elements = []

        # title
        elements.append(Paragraph("SOC Incident Report", title_style))
        elements.append(Spacer(1, 12))

        # report info
        elements.append(Paragraph(f"Report Period: Last {days} days", normal_style))
        elements.append(Paragraph(f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M')}", normal_style))
        elements.append(Spacer(1, 20))

        # summary section
        elements.append(Paragraph("Executive Summary", heading_style))
        elements.append(Spacer(1, 10))

        summary_table_data = [
            ['Metric', 'Value'],
            ['Total Incidents', str(summary['total_incidents'])],
            ['Escalated', str(summary['escalated'])],
            ['KVKK Relevant', str(summary['kvkk_relevant'])],
            ['Mean Time to Resolve', f"{summary['mttr_hours']} hours" if summary['mttr_hours'] else 'N/A'],
        ]

        summary_table = Table(summary_table_data, colWidths=[3*inch, 2*inch])
        summary_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.grey),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
            ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, 0), 12),
            ('BOTTOMPADDING', (0, 0), (-1, 0), 12),
            ('BACKGROUND', (0, 1), (-1, -1), colors.beige),
            ('GRID', (0, 0), (-1, -1), 1, colors.black),
        ]))
        elements.append(summary_table)
        elements.append(Spacer(1, 20))

        # severity breakdown
        if summary['by_severity']:
            elements.append(Paragraph("Incidents by Severity", heading_style))
            elements.append(Spacer(1, 10))

            sev_data = [['Severity', 'Count']]
            for sev in ['critical', 'high', 'medium', 'low']:
                if sev in summary['by_severity']:
                    sev_data.append([sev.upper(), str(summary['by_severity'][sev])])

            sev_table = Table(sev_data, colWidths=[2.5*inch, 1.5*inch])
            sev_table.setStyle(TableStyle([
                ('BACKGROUND', (0, 0), (-1, 0), colors.darkblue),
                ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
                ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
                ('GRID', (0, 0), (-1, -1), 1, colors.black),
            ]))
            elements.append(sev_table)
            elements.append(Spacer(1, 20))

        # incident type breakdown
        if summary['by_type']:
            elements.append(Paragraph("Incidents by Type", heading_style))
            elements.append(Spacer(1, 10))

            type_data = [['Type', 'Count']]
            for itype, count in summary['by_type'].items():
                type_data.append([itype.replace('_', ' ').title(), str(count)])

            type_table = Table(type_data, colWidths=[3*inch, 1.5*inch])
            type_table.setStyle(TableStyle([
                ('BACKGROUND', (0, 0), (-1, 0), colors.darkgreen),
                ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
                ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
                ('GRID', (0, 0), (-1, -1), 1, colors.black),
            ]))
            elements.append(type_table)
            elements.append(Spacer(1, 20))

        # recent incidents list (top 10)
        if summary['incidents']:
            elements.append(Paragraph("Recent Incidents", heading_style))
            elements.append(Spacer(1, 10))

            inc_data = [['ID', 'Title', 'Severity', 'Status']]
            for inc in summary['incidents'][:10]:
                inc_data.append([
                    str(inc['id']),
                    inc['title'][:40] + '...' if len(inc['title']) > 40 else inc['title'],
                    inc['severity'].upper(),
                    inc['status'],
                ])

            inc_table = Table(inc_data, colWidths=[0.5*inch, 3.5*inch, 1*inch, 1*inch])
            inc_table.setStyle(TableStyle([
                ('BACKGROUND', (0, 0), (-1, 0), colors.darkred),
                ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
                ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
                ('FONTSIZE', (0, 0), (-1, -1), 8),
                ('GRID', (0, 0), (-1, -1), 0.5, colors.grey),
            ]))
            elements.append(inc_table)

        # build pdf
        doc.build(elements)
        buffer.seek(0)
        return buffer, None

    def generate_incident_detail_report(self, incident_id):
        """generate detailed report for single incident"""
        incident = get_incident(incident_id)
        if not incident:
            return None, "Incident not found"

        timeline = get_timeline(incident_id)
        compliance = get_compliance_checks(incident_id=incident_id)

        return {
            'incident': incident,
            'timeline': timeline,
            'compliance_checks': compliance,
            'generated_at': datetime.now().isoformat(),
        }


# singleton
_generator = None

def get_report_generator():
    global _generator
    if _generator is None:
        _generator = ReportGenerator()
    return _generator


if __name__ == "__main__":
    gen = get_report_generator()

    print("Report Generator Status:")
    print(f"  Pandas available: {gen.pandas_ok}")
    print(f"  PDF (reportlab) available: {gen.pdf_ok}")

    print("\nGenerating summary...")
    summary = gen.generate_incident_summary(days=30)
    print(f"  Total incidents: {summary['total_incidents']}")
    print(f"  By severity: {summary['by_severity']}")
