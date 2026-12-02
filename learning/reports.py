"""Post-incident reports, built only from saved records. No AI writes any part of them."""

import hashlib
import re
from collections import Counter
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID

from sqlalchemy import or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.models import (
    EventRecord,
    IncidentAlertRecord,
    IncidentRecord,
    IncidentReportRecord,
    ResponseActionRecord,
)
from intelligence import mitre
from learning.feedback import Subject, load_verdicts
from shared.config import is_simulated_asset
from shared.events import Severity

MAX_ALERTS = 500
MAX_AUTOMATIC = 10
_REPORTED = (Severity.MEDIUM.value, Severity.HIGH.value, Severity.CRITICAL.value)

_FOLLOW_UP = {
    mitre.Tactic.CREDENTIAL_ACCESS: "Change passwords that may be exposed, and check MFA.",
    mitre.Tactic.PERSISTENCE: "Check startup entries, scheduled tasks and sign-in settings.",
    mitre.Tactic.PRIVILEGE_ESCALATION: "Review admin accounts, sudo rules and setuid files.",
    mitre.Tactic.LATERAL_MOVEMENT: "Check the other devices this one connected to.",
    mitre.Tactic.COMMAND_AND_CONTROL: "Investigate the outbound addresses.",
    mitre.Tactic.EXFILTRATION: "Work out what data was exposed, and who must be told.",
    mitre.Tactic.IMPACT: "Check that services and backups are complete and working.",
}


async def build_report(
    session: AsyncSession, incident: IncidentRecord, created_by: str
) -> IncidentReportRecord:
    alerts = (
        await session.scalars(
            select(IncidentAlertRecord)
            .where(IncidentAlertRecord.incident_id == incident.id)
            .order_by(IncidentAlertRecord.event_time, IncidentAlertRecord.alert_id)
            .limit(MAX_ALERTS)
        )
    ).all()
    alert_ids = [alert.alert_id for alert in alerts]
    actions = (
        await session.scalars(
            select(ResponseActionRecord)
            .where(
                or_(
                    ResponseActionRecord.incident_id == incident.id,
                    ResponseActionRecord.alert_id.in_(alert_ids),
                )
            )
            .order_by(ResponseActionRecord.created_at)
        )
    ).all()
    decoys = await session.execute(
        select(
            EventRecord.event_time,
            EventRecord.payload["interaction"].astext,
            EventRecord.payload["template"].astext,
        )
        .where(
            EventRecord.kind == "deception",
            EventRecord.asset_id.in_(incident.asset_ids),
            EventRecord.event_time.between(incident.first_seen, incident.last_seen),
        )
        .order_by(EventRecord.event_time)
        .limit(100)
    )
    verdict = (await load_verdicts(session)).get((Subject.INCIDENT, incident.id))

    tactics = mitre.tactics(incident.technique_ids)
    now = datetime.now(UTC)
    simulated = all(is_simulated_asset(asset) for asset in incident.asset_ids)
    content: dict[str, Any] = {
        "incident_id": str(incident.id),
        "title": incident.title,
        "simulated": simulated,
        "generated_at": now.isoformat(),
        "severity": incident.severity,
        "risk_score": incident.risk_score,
        "risk_factors": incident.factors,
        "first_seen": incident.first_seen.isoformat(),
        "last_seen": incident.last_seen.isoformat(),
        "assets": incident.asset_ids,
        "verdict": verdict.value if verdict else "not reviewed",
        "techniques": [
            {"id": item, "name": found.name if found else "Unknown"}
            for item in incident.technique_ids
            for found in [mitre.lookup(item)]
        ],
        "possible_tactics": [tactic.value for tactic in tactics],
        "alert_count": incident.alert_count,
        "alerts_by_detector": dict(Counter(alert.detector for alert in alerts)),
        "timeline": [
            {
                "time": alert.event_time.isoformat(),
                "asset_id": alert.asset_id,
                "title": alert.title,
                "detector": alert.detector,
                "risk_score": alert.risk_score,
                "link_score": alert.link_score,
                "link_reasons": [reason["detail"] for reason in alert.reasons],
            }
            for alert in alerts
        ],
        "responses": [
            {
                "time": action.created_at.isoformat(),
                "action": action.action,
                "asset_id": action.asset_id,
                "mode": action.mode,
                "status": action.status,
                "detail": action.detail,
            }
            for action in actions
        ],
        "decoy_activity": [
            {"time": time.isoformat(), "interaction": interaction, "decoy": template}
            for time, interaction, template in decoys.all()
        ],
        "follow_up": [
            *(_FOLLOW_UP[tactic] for tactic in tactics if tactic in _FOLLOW_UP),
            "Record whether this incident was real, to improve future detection.",
        ],
        "limitations": [
            "Links between alerts are leads, not proof of cause.",
            "Activity that was not collected or detected is missing.",
            "Decoy activity is from the same devices and period, but may be unrelated.",
            f"Only the first {MAX_ALERTS} alerts are listed."
            if incident.alert_count > len(alerts)
            else "All alerts saved at the time are listed.",
        ],
    }
    markdown = _markdown(content)
    record = IncidentReportRecord(
        incident_id=incident.id,
        title=incident.title,
        severity=incident.severity,
        simulated=simulated,
        created_at=now,
        created_by=created_by,
        content=content,
        markdown=markdown,
        sha256=hashlib.sha256(markdown.encode()).hexdigest(),
    )
    session.add(record)
    await session.flush()
    return record


async def create_due_reports(
    session: AsyncSession, inactive_before: datetime, now: datetime
) -> int:
    """Create a report for each finished incident that does not have one."""
    reported = select(IncidentReportRecord.incident_id).where(
        IncidentReportRecord.created_at >= IncidentRecord.last_seen,
        IncidentReportRecord.incident_id == IncidentRecord.id,
    )
    incidents = (
        await session.scalars(
            select(IncidentRecord)
            .where(
                IncidentRecord.merged_into.is_(None),
                IncidentRecord.severity.in_(_REPORTED),
                IncidentRecord.last_seen < inactive_before,
                # Do not create reports for old incidents when first installed.
                IncidentRecord.last_seen >= now - timedelta(days=7),
                ~reported.exists(),
            )
            .order_by(IncidentRecord.last_seen)
            .limit(MAX_AUTOMATIC)
        )
    ).all()
    for incident in incidents:
        await build_report(session, incident, "system")
    return len(incidents)


async def find_incident(
    session: AsyncSession, incident_id: UUID
) -> IncidentRecord | None:
    incident = await session.get(IncidentRecord, incident_id)
    if incident is not None and incident.merged_into is not None:
        incident = await session.get(IncidentRecord, incident.merged_into)
    return incident


def _safe(value: object) -> str:
    """Stop saved text from becoming Markdown links, images, HTML or table cells."""
    text = re.sub(r"[\x00-\x1f\x7f]+", " ", str(value))
    return re.sub(r"([\\`*_{}\[\]()<>#+!|~&:])", r"\\\1", text)


def _table(headings: list[str], rows: list[list[object]]) -> list[str]:
    if not rows:
        return ["None recorded.", ""]
    return [
        f"| {' | '.join(headings)} |",
        f"| {' | '.join('---' for _ in headings)} |",
        *(f"| {' | '.join(_safe(value) for value in row)} |" for row in rows),
        "",
    ]


def _markdown(content: dict[str, Any]) -> str:
    lines = [f"# Incident report: {_safe(content['title'])}", ""]
    if content["simulated"]:
        lines += ["> **SIMULATED INCIDENT: this did not happen on a real system.**", ""]
    lines += _table(
        ["Detail", "Value"],
        [
            ["Incident", content["incident_id"]],
            ["Severity", content["severity"]],
            ["Risk score", content["risk_score"]],
            ["First seen", content["first_seen"]],
            ["Last seen", content["last_seen"]],
            ["Assets", ", ".join(content["assets"])],
            ["Review", content["verdict"]],
            ["Possible MITRE tactics", ", ".join(content["possible_tactics"]) or "None"],
            ["Report created", content["generated_at"]],
        ],
    )
    lines += ["## Why this risk score", ""]
    lines += _table(
        ["Reason", "Points"],
        [[item["detail"], item["weight"]] for item in content["risk_factors"]],
    )
    lines += ["## Techniques", ""]
    lines += _table(
        ["ID", "Name"], [[item["id"], item["name"]] for item in content["techniques"]]
    )
    lines += ["## Timeline", ""]
    lines += _table(
        ["Time", "Asset", "Alert", "Detector", "Risk", "Why it was linked"],
        [
            [
                item["time"],
                item["asset_id"],
                item["title"],
                item["detector"],
                item["risk_score"],
                "; ".join(item["link_reasons"]) or "Not linked when it arrived",
            ]
            for item in content["timeline"]
        ],
    )
    lines += ["## Responses", ""]
    lines += _table(
        ["Time", "Action", "Asset", "Mode", "Status", "Details"],
        [
            [
                item["time"],
                item["action"],
                item["asset_id"],
                "DRY RUN" if item["mode"] == "dry_run" else item["mode"],
                item["status"],
                item["detail"],
            ]
            for item in content["responses"]
        ],
    )
    lines += ["## Decoy activity", ""]
    lines += _table(
        ["Time", "Interaction", "Decoy"],
        [
            [item["time"], item["interaction"], item["decoy"]]
            for item in content["decoy_activity"]
        ],
    )
    for heading, key in (("Follow-up", "follow_up"), ("Limitations", "limitations")):
        lines += [f"## {heading}", "", *(f"- {item}" for item in content[key]), ""]
    return "\n".join(lines)
