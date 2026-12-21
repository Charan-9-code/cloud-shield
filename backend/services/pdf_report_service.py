"""PDF security activity report generator using ReportLab Platypus."""

import io
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from xml.sax.saxutils import escape

from reportlab.graphics.charts.barcharts import VerticalBarChart
from reportlab.graphics.shapes import Drawing, String
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import (
    PageBreak,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

from backend.errors import AppError
from backend.services.csv_service import get_dashboard_statistics
from backend.utils.validators import (
    ALLOWED_EVENT_TYPES,
    normalize_timestamp,
    normalize_user_id,
)

MAX_REPORT_EVENTS = 2000

NAVY = colors.HexColor("#0e1c30")
SLATE = colors.HexColor("#1b2e4b")
ACCENT = colors.HexColor("#2fcec2")
MUTED = colors.HexColor("#5c6f8a")
BORDER = colors.HexColor("#cbd5e1")
ROW_ALT = colors.HexColor("#f8fafc")

SEVERITY_COLORS = {
    "LOW": colors.HexColor("#16a34a"),
    "MEDIUM": colors.HexColor("#2563eb"),
    "HIGH": colors.HexColor("#d97706"),
    "CRITICAL": colors.HexColor("#dc2626"),
}


def parse_report_filters(payload):
    """Validate report request filters and resolve the UTC date range."""
    data = payload or {}
    period = str(data.get("period", "all")).strip().lower()
    if period not in {"24h", "7d", "30d", "all", "custom"}:
        raise AppError("Period must be 24h, 7d, 30d, all, or custom.")

    now = datetime.now(timezone.utc)
    start = None
    end = None
    period_label = "All available events"

    if period == "24h":
        start = (now - timedelta(hours=24)).strftime("%Y-%m-%dT%H:%M:%SZ")
        end = now.strftime("%Y-%m-%dT%H:%M:%SZ")
        period_label = "Last 24 hours (%s to %s)" % (start, end)
    elif period == "7d":
        start = (now - timedelta(days=7)).strftime("%Y-%m-%dT%H:%M:%SZ")
        end = now.strftime("%Y-%m-%dT%H:%M:%SZ")
        period_label = "Last 7 days (%s to %s)" % (start, end)
    elif period == "30d":
        start = (now - timedelta(days=30)).strftime("%Y-%m-%dT%H:%M:%SZ")
        end = now.strftime("%Y-%m-%dT%H:%M:%SZ")
        period_label = "Last 30 days (%s to %s)" % (start, end)
    elif period == "custom":
        raw_start = str(data.get("start", "")).strip()
        raw_end = str(data.get("end", "")).strip()
        if not raw_start and not raw_end:
            raise AppError("Select a start date or end date for a custom date range.")
        if raw_start:
            text = raw_start + "T00:00:00Z" if len(raw_start) == 10 else raw_start
            start = normalize_timestamp(text)
            if not start:
                raise AppError("The start date is not a valid date.")
        if raw_end:
            text = raw_end + "T23:59:59Z" if len(raw_end) == 10 else raw_end
            end = normalize_timestamp(text)
            if not end:
                raise AppError("The end date is not a valid date.")
        if start and end and start > end:
            raise AppError("The start of the date range is after the end.")
        period_label = "Custom range (%s to %s)" % (start or "beginning", end or "latest")

    user_id = None
    raw_user = str(data.get("user_id", "")).strip()
    if raw_user:
        user_id = normalize_user_id(raw_user)
        if not user_id:
            raise AppError("The user id filter is not valid.")

    event_type = None
    raw_type = str(data.get("event_type", "")).strip().upper()
    if raw_type:
        if raw_type not in ALLOWED_EVENT_TYPES:
            raise AppError("%s is not a supported event type." % raw_type)
        event_type = raw_type

    severity = None
    raw_sev = str(data.get("severity", "")).strip().upper()
    if raw_sev:
        if raw_sev not in {"LOW", "MEDIUM", "HIGH", "CRITICAL"}:
            raise AppError("%s is not a supported severity." % raw_sev)
        severity = raw_sev

    return {
        "period": period,
        "period_label": period_label,
        "start": start,
        "end": end,
        "user_id": user_id,
        "event_type": event_type,
        "severity": severity,
    }


def fetch_report_data(db, filters):
    """Fetch filtered events and alerts through CsvService without touching DynamoDB."""
    events = []
    cursor = None
    while len(events) < MAX_REPORT_EVENTS:
        page = db.query_events(
            user_id=filters["user_id"],
            severity=filters["severity"],
            event_type=filters["event_type"],
            start=filters["start"],
            end=filters["end"],
            limit=100,
            cursor=cursor,
            ascending=False,
        )
        events.extend(page.get("items", []))
        cursor = page.get("next_cursor")
        if not cursor:
            break

    events = events[:MAX_REPORT_EVENTS]
    if not events:
        raise AppError(
            "No security events matched the selected filters. Adjust the date range or filters and try again.",
            404,
        )

    matched_event_ids = {event["event_id"] for event in events}
    alerts = []
    alert_cursor = None
    while True:
        page = db.query_alerts(
            severity=filters["severity"] if filters["severity"] in {"HIGH", "CRITICAL"} else None,
            start=filters["start"],
            end=filters["end"],
            limit=100,
            cursor=alert_cursor,
        )
        for alert in page.get("items", []):
            if alert["event_id"] in matched_event_ids:
                alerts.append(alert)
        alert_cursor = page.get("next_cursor")
        if not alert_cursor:
            break

    stats = get_dashboard_statistics(events, alerts, recent_events=len(events), recent_alerts=len(alerts))
    user_summary = _build_user_summary(events)
    suspicious_events = _build_suspicious_summary(events)
    return {
        "events": events,
        "alerts": alerts,
        "stats": stats,
        "user_summary": user_summary,
        "suspicious_events": suspicious_events,
    }


def _build_user_summary(events):
    users = defaultdict(
        lambda: {"total": 0, "login_success": 0, "login_failed": 0, "high": 0, "critical": 0}
    )
    for event in events:
        row = users[event["user_id"]]
        row["total"] += 1
        if event["event_type"] == "LOGIN_SUCCESS":
            row["login_success"] += 1
        elif event["event_type"] == "LOGIN_FAILED":
            row["login_failed"] += 1
        if event["severity"] == "HIGH":
            row["high"] += 1
        elif event["severity"] == "CRITICAL":
            row["critical"] += 1
    return [
        {"user_id": uid, **counts}
        for uid, counts in sorted(users.items(), key=lambda item: (-item[1]["total"], item[0]))
    ]


def _build_suspicious_summary(events):
    flagged_types = {
        "MULTIPLE_FAILED_LOGINS",
        "UNAUTHORIZED_ACCESS",
        "SUSPICIOUS_IP_ACTIVITY",
    }
    return [
        event
        for event in events
        if event["event_type"] in flagged_types or event["severity"] in {"HIGH", "CRITICAL"}
    ]


def _build_severity_chart(by_severity):
    drawing = Drawing(460, 175)
    drawing.add(
        String(10, 160, "Events by Severity Level", fontName="Helvetica-Bold", fontSize=10, fillColor=NAVY)
    )
    chart = VerticalBarChart()
    chart.x = 45
    chart.y = 30
    chart.height = 115
    chart.width = 390
    labels = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]
    values = [int(by_severity.get(label, 0)) for label in labels]
    chart.data = [values]
    chart.categoryAxis.categoryNames = labels
    chart.categoryAxis.labels.fontName = "Helvetica-Bold"
    chart.categoryAxis.labels.fontSize = 9
    chart.valueAxis.valueMin = 0
    max_val = max(values) if values else 0
    chart.valueAxis.valueMax = max(max_val + 2, 5)
    chart.valueAxis.valueStep = max(1, (chart.valueAxis.valueMax // 5) or 1)
    chart.bars[0].fillColor = ACCENT
    for idx, label in enumerate(labels):
        chart.bars[(0, idx)].fillColor = SEVERITY_COLORS[label]
    chart.barLabelFormat = "%d"
    chart.barLabels.nudge = 6
    chart.barLabels.fontName = "Helvetica-Bold"
    chart.barLabels.fontSize = 8
    drawing.add(chart)
    return drawing


def _styled_table(rows, col_widths, repeat_rows=1):
    table = Table(rows, colWidths=col_widths, repeatRows=repeat_rows)
    table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), NAVY),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, 0), 8.5),
                ("BOTTOMPADDING", (0, 0), (-1, 0), 7),
                ("TOPPADDING", (0, 0), (-1, 0), 7),
                ("FONTNAME", (0, 1), (-1, -1), "Helvetica"),
                ("FONTSIZE", (0, 1), (-1, -1), 8),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, ROW_ALT]),
                ("GRID", (0, 0), (-1, -1), 0.4, BORDER),
                ("LEFTPADDING", (0, 0), (-1, -1), 5),
                ("RIGHTPADDING", (0, 0), (-1, -1), 5),
                ("TOPPADDING", (0, 1), (-1, -1), 5),
                ("BOTTOMPADDING", (0, 1), (-1, -1), 5),
            ]
        )
    )
    return table


def _draw_page_chrome(canvas, doc):
    canvas.saveState()
    canvas.setFont("Helvetica", 8)
    canvas.setFillColor(MUTED)
    canvas.drawString(16 * mm, 12 * mm, "CC0502 Security Log Viewer · CSV Security Activity Report")
    canvas.drawRightString(A4[0] - 16 * mm, 12 * mm, "Page %d" % doc.page)
    canvas.restoreState()


def generate_security_pdf(db, filters, sns_enabled=False):
    """Build and return (pdf_bytes, metadata) for the filtered CSV security events."""
    report_data = fetch_report_data(db, filters)
    events = report_data["events"]
    alerts = report_data["alerts"]
    stats = report_data["stats"]
    user_summary = report_data["user_summary"]
    suspicious = report_data["suspicious_events"]

    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    buffer = io.BytesIO()
    doc = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        leftMargin=16 * mm,
        rightMargin=16 * mm,
        topMargin=16 * mm,
        bottomMargin=18 * mm,
        title="CC0502 Security Activity Report",
        author="CC0502 Security Log Viewer",
    )

    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "CoverTitle", parent=styles["Title"], fontName="Helvetica-Bold", fontSize=22, textColor=NAVY, spaceAfter=6
    )
    subtitle_style = ParagraphStyle(
        "CoverSub", parent=styles["Heading2"], fontName="Helvetica", fontSize=13, textColor=SLATE, spaceAfter=14
    )
    h1_style = ParagraphStyle(
        "SectionH1", parent=styles["Heading2"], fontName="Helvetica-Bold", fontSize=13, textColor=NAVY, spaceBefore=10, spaceAfter=6
    )
    body_style = ParagraphStyle(
        "Body", parent=styles["Normal"], fontName="Helvetica", fontSize=9.5, leading=13, textColor=colors.HexColor("#1e293b")
    )
    cell_style = ParagraphStyle(
        "Cell", parent=styles["Normal"], fontName="Helvetica", fontSize=7.8, leading=10, textColor=colors.HexColor("#1e293b")
    )
    note_style = ParagraphStyle(
        "Note", parent=styles["Normal"], fontName="Helvetica-Oblique", fontSize=9, textColor=colors.HexColor("#92400e"), spaceAfter=8
    )

    story = []

    # Section 1: Report Cover
    story.append(Paragraph("CC0502 Security Log Viewer", title_style))
    story.append(Paragraph("Security Activity Report", subtitle_style))
    cover_rows = [
        ["Field", "Value"],
        ["Project Title", "CC0502 Security Log Viewer & Chronological Incident Timeline Platform"],
        ["Report Title", "Security Activity Report"],
        ["Generated At", generated_at],
        ["Reporting Period", Paragraph(escape(filters["period_label"]), cell_style)],
        ["Data Source", "CSV (CsvService)"],
        ["Total Events Included", str(stats["total_events"])],
        ["User Filter", escape(filters["user_id"] or "All users")],
        ["Event Type Filter", escape(filters["event_type"] or "All event types")],
        ["Severity Filter", escape(filters["severity"] or "All severities")],
    ]
    story.append(_styled_table(cover_rows, [50 * mm, 128 * mm]))
    story.append(Spacer(1, 12))

    # Section 2: Executive Summary
    story.append(Paragraph("Executive Summary", h1_style))
    exec_rows = [
        ["Metric", "Count", "Metric", "Count"],
        ["Total Security Events", str(stats["total_events"]), "HIGH-Priority Events", str(stats["high"])],
        ["Successful Logins", str(stats["login_success"]), "CRITICAL Events", str(stats["critical"])],
        ["Failed Logins", str(stats["login_failed"]), "Total Security Alerts", str(stats["total_alerts"])],
    ]
    story.append(_styled_table(exec_rows, [52 * mm, 37 * mm, 52 * mm, 37 * mm]))
    story.append(Spacer(1, 10))

    # Section 3: Security Event Distribution
    story.append(Paragraph("Security Event Distribution", h1_style))
    sev_rows = [
        ["Severity", "Count"],
        ["LOW", str(stats["by_severity"]["LOW"])],
        ["MEDIUM", str(stats["by_severity"]["MEDIUM"])],
        ["HIGH", str(stats["by_severity"]["HIGH"])],
        ["CRITICAL", str(stats["by_severity"]["CRITICAL"])],
    ]
    story.append(_styled_table(sev_rows, [89 * mm, 89 * mm]))
    story.append(Spacer(1, 8))
    story.append(_build_severity_chart(stats["by_severity"]))
    story.append(PageBreak())

    # Section 4: Recent Security Activities
    story.append(Paragraph("Recent Security Activities (Newest First)", h1_style))
    activity_rows = [
        ["Timestamp (UTC)", "Event ID", "User ID", "Event Type", "IP Address", "Severity", "Description"]
    ]
    for event in events:
        activity_rows.append(
            [
                Paragraph(escape(event["timestamp"].replace("T", " ").replace("Z", "")), cell_style),
                Paragraph(escape(event["event_id"]), cell_style),
                Paragraph(escape(event["user_id"]), cell_style),
                Paragraph(escape(event["event_type"]), cell_style),
                Paragraph(escape(event["ip_address"]), cell_style),
                Paragraph(escape(event["severity"]), cell_style),
                Paragraph(escape(event["description"]), cell_style),
            ]
        )
    story.append(
        _styled_table(
            activity_rows,
            [27 * mm, 20 * mm, 18 * mm, 30 * mm, 23 * mm, 17 * mm, 43 * mm],
        )
    )
    story.append(Spacer(1, 12))

    # Section 5: Suspicious Activity Analysis
    story.append(Paragraph("Suspicious Activity Analysis", h1_style))
    mfl_count = stats["by_type"]["MULTIPLE_FAILED_LOGINS"]
    unauth_count = stats["by_type"]["UNAUTHORIZED_ACCESS"]
    susp_ip_count = stats["by_type"]["SUSPICIOUS_IP_ACTIVITY"]
    story.append(
        Paragraph(
            escape(
                "Rule-based analysis of the %d filtered events identified %d repeated failed-login bursts, "
                "%d unauthorized access events, %d suspicious IP activity events, %d HIGH-priority events, "
                "and %d CRITICAL events."
                % (
                    stats["total_events"],
                    mfl_count,
                    unauth_count,
                    susp_ip_count,
                    stats["high"],
                    stats["critical"],
                )
            ),
            body_style,
        )
    )
    story.append(Spacer(1, 6))
    if suspicious:
        susp_rows = [["Event ID", "User ID", "Event Type", "Severity", "Detection Reason"]]
        for event in suspicious:
            susp_rows.append(
                [
                    Paragraph(escape(event["event_id"]), cell_style),
                    Paragraph(escape(event["user_id"]), cell_style),
                    Paragraph(escape(event["event_type"]), cell_style),
                    Paragraph(escape(event["severity"]), cell_style),
                    Paragraph(escape(event.get("detection_reason", "")), cell_style),
                ]
            )
        story.append(_styled_table(susp_rows, [22 * mm, 20 * mm, 34 * mm, 18 * mm, 84 * mm]))
    else:
        story.append(Paragraph("No HIGH, CRITICAL, or suspicious rule matches were recorded in this period.", body_style))
    story.append(Spacer(1, 12))

    # Section 6: User Activity Summary
    story.append(Paragraph("User Activity Summary", h1_style))
    user_rows = [["User ID", "Total Events", "Successful Logins", "Failed Logins", "HIGH Events", "CRITICAL Events"]]
    for user in user_summary:
        user_rows.append(
            [
                Paragraph(escape(user["user_id"]), cell_style),
                str(user["total"]),
                str(user["login_success"]),
                str(user["login_failed"]),
                str(user["high"]),
                str(user["critical"]),
            ]
        )
    story.append(_styled_table(user_rows, [38 * mm, 26 * mm, 30 * mm, 28 * mm, 28 * mm, 28 * mm]))
    story.append(Spacer(1, 12))

    # Section 7: Alert Summary
    story.append(Paragraph("Alert Summary", h1_style))
    if not sns_enabled:
        story.append(
            Paragraph(
                "SNS notifications disabled – alerts were identified locally but no emails were sent.",
                note_style,
            )
        )
    if alerts:
        event_reasons = {e["event_id"]: e.get("detection_reason", "") for e in events}
        alert_rows = [["Alert ID", "User ID", "Timestamp (UTC)", "Severity", "Detection Reason", "Status"]]
        for alert in alerts:
            status_label = "SNS Disabled" if alert.get("notification_status") == "DISABLED" else str(alert.get("notification_status", ""))
            reason = event_reasons.get(alert["event_id"], alert.get("message", ""))
            alert_rows.append(
                [
                    Paragraph(escape(alert["alert_id"]), cell_style),
                    Paragraph(escape(alert["user_id"]), cell_style),
                    Paragraph(escape(alert["timestamp"].replace("T", " ").replace("Z", "")), cell_style),
                    Paragraph(escape(alert["severity"]), cell_style),
                    Paragraph(escape(reason), cell_style),
                    Paragraph(escape(status_label), cell_style),
                ]
            )
        story.append(_styled_table(alert_rows, [24 * mm, 18 * mm, 28 * mm, 18 * mm, 66 * mm, 24 * mm]))
    else:
        story.append(Paragraph("No HIGH or CRITICAL alerts were generated for the selected filters.", body_style))
    story.append(Spacer(1, 12))

    # Section 8: Conclusion
    story.append(Paragraph("Conclusion", h1_style))
    conclusion = (
        "During the selected reporting period (%s), %d security events were analyzed from the CSV log store "
        "across %d user(s). Of these, %d were successful logins, %d were failed logins, %d were classified as HIGH "
        "severity, and %d were classified as CRITICAL severity. %d local alert(s) were recorded based on the "
        "configured rule set."
        % (
            filters["period_label"],
            stats["total_events"],
            len(user_summary),
            stats["login_success"],
            stats["login_failed"],
            stats["high"],
            stats["critical"],
            stats["total_alerts"],
        )
    )
    story.append(Paragraph(escape(conclusion), body_style))

    doc.build(story, onFirstPage=_draw_page_chrome, onLaterPages=_draw_page_chrome)
    pdf_bytes = buffer.getvalue()
    buffer.close()
    return pdf_bytes, {"total_events": stats["total_events"], "total_alerts": stats["total_alerts"]}
