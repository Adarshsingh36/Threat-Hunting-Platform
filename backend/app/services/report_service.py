
import csv
import json

from datetime import datetime, timezone, timedelta
from io import BytesIO, StringIO
from xml.sax.saxutils import escape

from reportlab.lib import styles
from sqlalchemy import select, func
from sqlalchemy.orm import Session

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
)

from app.models.security_event import SecurityEvent
from app.models.alert import Alert
from app.schemas.hunting import HuntingQuery
from app.services.hunting_query_service import (
    execute_custom_query,
)


def serialize_value(value):
    if isinstance(value, datetime):
        return value.isoformat()

    return value


def serialize_record(record):
    return {
        column.name: serialize_value(
            getattr(record, column.name)
        )
        for column in record.__table__.columns
    }


def generate_summary(db: Session, days: int):

    now = datetime.now(timezone.utc)
    start = now - timedelta(days=days)

    event_conditions = [
        SecurityEvent.event_time >= start,
        SecurityEvent.event_time <= now,
    ]

    alert_conditions = [
        Alert.last_seen >= start,
        Alert.last_seen <= now,
    ]

    total_events = db.scalar(
        select(func.count(SecurityEvent.id))
        .where(*event_conditions)
    ) or 0

    total_alerts = db.scalar(
        select(func.count(Alert.id))
        .where(*alert_conditions)
    ) or 0

    def distribution(model, column, conditions):
        rows = db.execute(
            select(column, func.count(model.id))
            .where(*conditions)
            .group_by(column)
        ).all()

        return {
            str(key): count
            for key, count in rows
        }

    return {
        "report_type": "Executive Security Summary",
        "generated_at": now.isoformat(),
        "period_start": start.isoformat(),
        "period_end": now.isoformat(),
        "summary": {
            "total_events": total_events,
            "total_alerts": total_alerts,
        },
        "event_severity": distribution(
            SecurityEvent,
            SecurityEvent.severity,
            event_conditions,
        ),
        "event_sources": distribution(
            SecurityEvent,
            SecurityEvent.source,
            event_conditions,
        ),
        "alert_severity": distribution(
            Alert,
            Alert.severity,
            alert_conditions,
        ),
        "alert_status": distribution(
            Alert,
            Alert.status,
            alert_conditions,
        ),
    }


def generate_detection_report(db: Session, days: int):

    report = generate_summary(db, days)

    start = datetime.fromisoformat(
        report["period_start"]
    )

    end = datetime.fromisoformat(
        report["period_end"]
    )

    alerts = db.scalars(
        select(Alert)
        .where(
            Alert.last_seen >= start,
            Alert.last_seen <= end,
        )
        .order_by(Alert.last_seen.desc(), Alert.id.desc())
        .limit(500)
    ).all()

    report["report_type"] = "Threat Detection Report"

    report["records"] = [
        serialize_record(alert)
        for alert in alerts
    ]

    report["returned_records"] = len(alerts)

    report["truncated"] = (
        report["summary"]["total_alerts"] > len(alerts)
    )

    return report


def generate_incident_report(db: Session, alert_id: str):

    alert = db.scalar(
        select(Alert)
        .where(Alert.alert_id == alert_id)
    )

    if alert is None:
        return None

    return {
        "report_type": "Incident Investigation Report",
        "generated_at": datetime.now(
            timezone.utc
        ).isoformat(),
        "records": [serialize_record(alert)],
    }


def generate_hunting_report(
    db: Session,
    query: HuntingQuery,
):

    result = execute_custom_query(db, query)

    return {
        "report_type": "Custom Hunting Report",
        "generated_at": datetime.now(
            timezone.utc
        ).isoformat(),
        "filters": query.model_dump(mode="json"),
        "summary": {
            "total_matches": result["total_matches"],
            "returned_events": result["returned_events"],
            "execution_time_ms": result["execution_time_ms"],
            "offset": result["offset"],
        },
        "truncated": (
            result["returned_events"]
            < result["total_matches"]
        ),
        "records": [
            serialize_record(event)
            for event in result["events"]
        ],
    }


def export_csv(report: dict):

    output = StringIO()

    records = report.get("records")

    def safe_cell(value):
        if value is None:
            return ""

        if isinstance(value, (dict, list)):
            value = json.dumps(
                value,
                ensure_ascii=False,
                default=str,
            )

        if isinstance(value, str):
            if (
                value.lstrip().startswith(
                    ("=", "+", "-", "@")
                )
                or value.startswith(("\t", "\r", "\n"))
            ):
                return "'" + value

        return value

    if records is not None:

        if records:
            writer = csv.DictWriter(
                output,
                fieldnames=list(records[0].keys()),
            )

            writer.writeheader()

            for record in records:
                writer.writerow({
                    key: safe_cell(value)
                    for key, value in record.items()
                })
        else:
            csv.writer(output).writerow(
                ["No matching records"]
            )

    else:
        writer = csv.writer(output)

        writer.writerow([
            "Section",
            "Metric",
            "Value",
        ])

        for section, values in report.items():

            if isinstance(values, dict):
                for key, value in values.items():
                    writer.writerow([
                        section,
                        safe_cell(key),
                        safe_cell(value),
                    ])
            else:
                writer.writerow([
                    "Metadata",
                    section,
                    safe_cell(values),
                ])

    return output.getvalue().encode("utf-8-sig")


def export_pdf(report: dict):

    buffer = BytesIO()

    document = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        rightMargin=36,
        leftMargin=36,
        topMargin=42,
        bottomMargin=42,
        title=report["report_type"],
        author="Threat Hunter",
    )

    styles = getSampleStyleSheet()

    styles["Title"].fontSize = 20
    styles["Title"].leading = 24

    styles["Heading2"].fontSize = 12
    styles["Heading2"].leading = 14
    styles["Heading2"].spaceBefore = 8
    styles["Heading2"].spaceAfter = 5
    styles["Heading2"].keepWithNext = True

    styles["BodyText"].fontSize = 9
    styles["BodyText"].leading = 11
    styles["BodyText"].spaceAfter = 2

    styles["Title"].textColor = colors.HexColor(
        "#0f172a"
    )

    styles["Heading2"].textColor = colors.HexColor(
        "#0369a1"
    )

    story = []

    def paragraph(value, style="BodyText"):
        text = escape(str(value))
        text = text.replace("\n", "<br/>")

        return Paragraph(text, styles[style])

    def add_section(title, values):

        story.append(paragraph(title, "Heading2"))

        rows = [
            [
                paragraph("Metric"),
                paragraph("Value"),
            ]
        ]

        for key, value in values.items():

            if isinstance(value, (dict, list)):
                value = json.dumps(
                    value,
                    ensure_ascii=False,
                    default=str,
                )

            rows.append([
                paragraph(
                    str(key).replace("_", " ").title()
                ),
                paragraph(
                    value if value is not None else "N/A"
                ),
            ])

        table = Table(
            rows,
            colWidths=[160, 350],
            repeatRows=1,
            splitByRow=1,
            splitInRow=1,
        )

        table.setStyle(TableStyle([
            (
                "BACKGROUND",
                (0, 0),
                (-1, 0),
                colors.HexColor("#dbeafe"),
            ),
            (
                "ROWBACKGROUNDS",
                (0, 1),
                (-1, -1),
                [
                    colors.white,
                    colors.HexColor("#f1f5f9"),
                ],
            ),
            (
                "VALIGN",
                (0, 0),
                (-1, -1),
                "TOP",
            ),
            (
                "BOTTOMPADDING",
                (0, 0),
                (-1, -1),
                4,
            ),
        ]))

        story.append(table)
        story.append(Spacer(1, 8))

    story.append(
        paragraph("THREAT HUNTER", "Title")
    )

    story.append(
        paragraph(report["report_type"], "Heading1")
    )

    story.append(
        paragraph(
            f"Generated: {report['generated_at']} (UTC)"
        )
    )

    if "period_start" in report:
        story.append(
            paragraph(
                f"Reporting period: "
                f"{report['period_start']} to "
                f"{report['period_end']}"
            )
        )

    story.append(Spacer(1, 12))

    story.append(
        paragraph(
            "Confidential - Security Operations"
        )
    )

    story.append(
        paragraph(
            "Detection alerts and event severity levels "
            "require analyst verification and do not "
            "independently establish a compromise."
        )
    )

    story.append(Spacer(1, 14))

    sections = {
        "summary": "Report Summary",
        "event_severity": "Event Severity Distribution",
        "event_sources": "Security Event Sources",
        "alert_severity": "Alert Severity Distribution",
        "alert_status": "Alert Status Distribution",
        "filters": "Applied Hunting Filters",
    }

    for key, title in sections.items():

        if key in report:
            add_section(title, report[key])

    if report.get("truncated"):
        story.append(
            paragraph(
                "Notice: This report contains a limited "
                "subset of matching records."
            )
        )

    records = report.get("records", [])

    for index, record in enumerate(records, start=1):

        fields = {
            key: value
            for key, value in record.items()
            if key not in ("id", "raw_event", "evidence")
        }

        add_section(f"Record {index}", fields)

        evidence = record.get("evidence")

        if evidence is None:
            evidence = record.get("raw_event")

        if evidence:
            story.append(
                paragraph("Security Evidence", "Heading3")
            )

            evidence_text = json.dumps(
                evidence,
                ensure_ascii=False,
                indent=2,
                default=str,
            )

            # Small paragraphs allow evidence to span pages.
            for line in evidence_text.splitlines():
                for position in range(0, len(line), 500):
                    story.append(
                        paragraph(
                            line[position:position + 500]
                        )
                    )

            story.append(Spacer(1, 12))

    if "records" in report and not records:
        story.append(
            paragraph("No matching records found.")
        )

    def footer(canvas, doc):

        canvas.saveState()
        canvas.setFont("Helvetica", 9)
        canvas.setFillColor(
            colors.HexColor("#64748b")
        )

        canvas.drawString(
            36, 22, "Threat Hunter | Confidential"
        )

        canvas.drawRightString(
            A4[0] - 36,
            22,
            f"Page {doc.page}",
        )

        canvas.restoreState()

    document.build(
        story,
        onFirstPage=footer,
        onLaterPages=footer,
    )

    buffer.seek(0)

    return buffer.getvalue()
