"""Repository: transaction-safe persistence operations over the ORM.

Encapsulates idempotent event/finding/incident writes, incident updates with
optimistic concurrency, investigation-action audit records, and filtered,
paginated reads. All writes are organization-scoped.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import List, Optional, Sequence, Tuple

from sqlalchemy import select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from . import db
from .models import (
    DetectionFindingRecord,
    InvestigationAction,
    SecurityEvent,
    SecurityIncident,
)


class ConcurrencyError(RuntimeError):
    """Raised when an incident update loses an optimistic-concurrency race."""


class Repository:
    def __init__(self, session: Session):
        self.session = session

    def lock_organization(self, organization_id: str, operation: str) -> None:
        """Serialize one organization-scoped operation until commit or rollback."""
        self.session.execute(
            text("SELECT pg_advisory_xact_lock(hashtextextended(:scope, 0))"),
            {"scope": operation + "/" + organization_id},
        )

    def _insert_unique(self, row, constraint: str) -> bool:
        """Insert an ORM row, preserving the outer transaction on a known race."""
        try:
            with self.session.begin_nested():
                self.session.add(row)
                self.session.flush()
        except IntegrityError as exc:
            diagnostic = getattr(exc.orig, "diag", None)
            if getattr(diagnostic, "constraint_name", None) != constraint:
                raise
            return False
        return True

    # --- Events -------------------------------------------------------------

    def upsert_event(self, event: SecurityEvent) -> Tuple[db.SecurityEventRow, bool]:
        """Insert an event idempotently. Returns (row, created)."""
        dedup = event.dedup_key()
        existing_query = select(db.SecurityEventRow).where(
            db.SecurityEventRow.organization_id == event.organization_id,
            db.SecurityEventRow.dedup_key == dedup,
        )
        existing = self.session.execute(existing_query).scalar_one_or_none()
        if existing is not None:
            return existing, False
        row = db.SecurityEventRow(
            event_id=event.event_id,
            schema_version=event.schema_version,
            source_event_id=event.source_event_id,
            source_type=event.source_type,
            event_timestamp=event.event_timestamp,
            ingestion_timestamp=event.ingestion_timestamp,
            identity_id=event.identity_id,
            session_id=event.session_id,
            host_id=event.host_id,
            resource_reference=event.resource_reference,
            action=event.action,
            outcome=event.outcome,
            organization_id=event.organization_id,
            data_origin=event.data_origin.value,
            source_metadata=event.source_metadata,
            normalized_attributes=event.normalized_attributes,
            dedup_key=dedup,
        )
        if self._insert_unique(row, "uq_event_org_dedup"):
            return row, True
        # The conflict winner committed while INSERT was waiting. PostgreSQL's
        # default READ COMMITTED gives this statement a new snapshot.
        return self.session.execute(existing_query).scalar_one(), False

    def get_event(
        self, event_id: str, organization_id: str
    ) -> Optional[db.SecurityEventRow]:
        return self.session.execute(
            select(db.SecurityEventRow).where(
                db.SecurityEventRow.event_id == event_id,
                db.SecurityEventRow.organization_id == organization_id,
            )
        ).scalar_one_or_none()

    # --- Findings -----------------------------------------------------------

    def add_finding(self, finding: DetectionFindingRecord) -> db.DetectionFindingRow:
        row = db.DetectionFindingRow(
            finding_id=finding.finding_id,
            schema_version=finding.schema_version,
            rule_id=finding.rule_id,
            rule_version=finding.rule_version,
            severity=finding.severity.value,
            confidence=finding.confidence,
            description=finding.description,
            evidence_references=finding.evidence_references,
            mapped_attack_techniques=finding.mapped_attack_techniques,
            detection_timestamp=finding.detection_timestamp,
            affected_identity=finding.affected_identity,
            affected_resource=finding.affected_resource,
            disposition=finding.disposition,
            organization_id=finding.organization_id,
            source_event_id=finding.source_event_id,
        )
        self.session.add(row)
        self.session.flush()
        return row

    # --- Incidents ----------------------------------------------------------

    def upsert_incident(
        self,
        incident: SecurityIncident,
        finding_ids: Sequence[str] = (),
        event_ids: Sequence[str] = (),
    ) -> Tuple[db.IncidentRow, bool]:
        """Create or update an incident idempotently by (org, correlation_key).

        On a repeat correlation key, links new findings/events and refreshes
        last_seen/severity instead of creating a duplicate incident.
        """
        existing_query = (
            select(db.IncidentRow)
            .where(
                db.IncidentRow.organization_id == incident.organization_id,
                db.IncidentRow.correlation_key == incident.correlation_key,
            )
            .with_for_update()
        )
        row = None
        if incident.correlation_key is not None:
            row = self.session.execute(existing_query).scalar_one_or_none()
        created = False
        if row is None:
            row = db.IncidentRow(
                incident_id=incident.incident_id,
                schema_version=incident.schema_version,
                title=incident.title,
                description=incident.description,
                severity=incident.severity.value,
                status=incident.status.value,
                created_at=incident.created_at,
                updated_at=incident.updated_at,
                first_seen=incident.first_seen,
                last_seen=incident.last_seen,
                assigned_analyst=incident.assigned_analyst,
                correlation_reason=incident.correlation_reason,
                affected_entities=incident.affected_entities,
                resolution_summary=incident.resolution_summary,
                close_reason=incident.close_reason,
                organization_id=incident.organization_id,
                correlation_key=incident.correlation_key,
            )
            created = self._insert_unique(row, "uq_incident_org_corr")
            if not created:
                row = self.session.execute(existing_query).scalar_one()

        if not created:
            # Escalate severity if the new evidence is more severe; refresh window.
            from .models import IncidentSeverity

            if (
                IncidentSeverity(incident.severity.value).rank
                > IncidentSeverity(row.severity).rank
            ):
                row.severity = incident.severity.value
            if incident.last_seen and (
                row.last_seen is None or incident.last_seen > row.last_seen
            ):
                row.last_seen = incident.last_seen
            row.updated_at = incident.updated_at

        self._link_findings(row.incident_id, finding_ids)
        self._link_events(row.incident_id, event_ids)
        self.session.flush()
        return row, created

    def _link_findings(self, incident_id: str, finding_ids: Sequence[str]) -> None:
        for fid in finding_ids:
            exists = self.session.execute(
                select(db.IncidentFindingRow).where(
                    db.IncidentFindingRow.incident_id == incident_id,
                    db.IncidentFindingRow.finding_id == fid,
                )
            ).scalar_one_or_none()
            if exists is None:
                self.session.add(
                    db.IncidentFindingRow(incident_id=incident_id, finding_id=fid)
                )

    def _link_events(self, incident_id: str, event_ids: Sequence[str]) -> None:
        for eid in event_ids:
            exists = self.session.execute(
                select(db.IncidentEventRow).where(
                    db.IncidentEventRow.incident_id == incident_id,
                    db.IncidentEventRow.event_id == eid,
                )
            ).scalar_one_or_none()
            if exists is None:
                self.session.add(
                    db.IncidentEventRow(incident_id=incident_id, event_id=eid)
                )

    def get_incident(
        self, incident_id: str, organization_id: str
    ) -> Optional[db.IncidentRow]:
        return self.session.execute(
            select(db.IncidentRow).where(
                db.IncidentRow.incident_id == incident_id,
                db.IncidentRow.organization_id == organization_id,
            )
        ).scalar_one_or_none()

    def update_incident(
        self,
        incident_id: str,
        organization_id: str,
        *,
        expected_version: Optional[int] = None,
        **fields,
    ) -> db.IncidentRow:
        """Update incident fields with optimistic concurrency.

        If ``expected_version`` is provided and does not match the stored
        ``row_version``, raises ConcurrencyError (prevents lost updates).
        """
        row = self.get_incident(incident_id, organization_id)
        if row is None:
            raise LookupError(
                f"incident {incident_id} not found in org {organization_id}"
            )
        if expected_version is not None and row.row_version != expected_version:
            raise ConcurrencyError(
                f"incident {incident_id} changed (expected v{expected_version}, "
                f"found v{row.row_version})"
            )
        for key, value in fields.items():
            setattr(row, key, value)
        row.row_version += 1
        from .models import _utcnow

        row.updated_at = _utcnow()
        self.session.flush()
        return row

    def list_incidents(
        self,
        organization_id: str,
        *,
        status: Optional[str] = None,
        severity: Optional[str] = None,
        assigned_analyst: Optional[str] = None,
        since: Optional[datetime] = None,
        limit: int = 50,
        offset: int = 0,
    ) -> Tuple[List[db.IncidentRow], int]:
        stmt = select(db.IncidentRow).where(
            db.IncidentRow.organization_id == organization_id
        )
        if status:
            stmt = stmt.where(db.IncidentRow.status == status)
        if severity:
            stmt = stmt.where(db.IncidentRow.severity == severity)
        if assigned_analyst:
            stmt = stmt.where(db.IncidentRow.assigned_analyst == assigned_analyst)
        if since:
            stmt = stmt.where(db.IncidentRow.created_at >= since)
        total = len(self.session.execute(stmt).scalars().all())
        stmt = (
            stmt.order_by(db.IncidentRow.created_at.desc()).limit(limit).offset(offset)
        )
        rows = list(self.session.execute(stmt).scalars().all())
        return rows, total

    def incident_findings(self, incident_id: str) -> List[db.DetectionFindingRow]:
        stmt = (
            select(db.DetectionFindingRow)
            .join(
                db.IncidentFindingRow,
                db.IncidentFindingRow.finding_id == db.DetectionFindingRow.finding_id,
            )
            .where(db.IncidentFindingRow.incident_id == incident_id)
        )
        return list(self.session.execute(stmt).scalars().all())

    def incident_events(self, incident_id: str) -> List[db.SecurityEventRow]:
        stmt = (
            select(db.SecurityEventRow)
            .join(
                db.IncidentEventRow,
                db.IncidentEventRow.event_id == db.SecurityEventRow.event_id,
            )
            .where(db.IncidentEventRow.incident_id == incident_id)
        )
        return list(self.session.execute(stmt).scalars().all())

    # --- Investigation audit (tamper-evident hash chain) --------------------

    @staticmethod
    def _canonical_action(row_like) -> str:
        """Deterministic serialization of the security-relevant fields that the
        hash commits to. Changing any of these for a persisted row will break
        the chain at that point and every entry after it."""
        import json

        ts = row_like.timestamp
        # PostgreSQL returns timestamptz in the session zone. Model timestamps
        # are UTC, so canonicalize to that same instant before verifying.
        ts_s = ts.astimezone(timezone.utc).isoformat()
        return json.dumps(
            {
                "action_id": row_like.action_id,
                "incident_id": row_like.incident_id,
                "analyst_id": row_like.analyst_id,
                "action_type": row_like.action_type,
                "previous_value": row_like.previous_value,
                "updated_value": row_like.updated_value,
                "note": row_like.note,
                "timestamp": ts_s,
                "organization_id": row_like.organization_id,
            },
            sort_keys=True,
            separators=(",", ":"),
        )

    @classmethod
    def _entry_hash(cls, prev_hash: str, row_like) -> str:
        import hashlib

        basis = (prev_hash or "") + "|" + cls._canonical_action(row_like)
        return hashlib.sha256(basis.encode("utf-8")).hexdigest()

    def _last_chain_row(self, organization_id: str):
        return self.session.execute(
            select(db.InvestigationActionRow)
            .where(db.InvestigationActionRow.organization_id == organization_id)
            .order_by(db.InvestigationActionRow.chain_seq.desc())
            .limit(1)
        ).scalar_one_or_none()

    def add_action(self, action: InvestigationAction) -> db.InvestigationActionRow:
        if self.get_incident(action.incident_id, action.organization_id) is None:
            raise LookupError("No incident in the action's organization")
        # Serialize the tail read even when the chain is still empty.
        self.lock_organization(action.organization_id, "audit-chain")
        last = self._last_chain_row(action.organization_id)
        prev_hash = last.entry_hash if last else ""
        chain_seq = (last.chain_seq + 1) if last else 1
        row = db.InvestigationActionRow(
            action_id=action.action_id,
            incident_id=action.incident_id,
            analyst_id=action.analyst_id,
            action_type=action.action_type.value,
            previous_value=action.previous_value,
            updated_value=action.updated_value,
            note=action.note,
            timestamp=action.timestamp,
            organization_id=action.organization_id,
            chain_seq=chain_seq,
            prev_hash=prev_hash,
        )
        row.entry_hash = self._entry_hash(prev_hash, row)
        self.session.add(row)
        self.session.flush()
        return row

    def verify_audit_chain(self, organization_id: str) -> bool:
        """Recompute the org's audit hash chain in order and confirm every
        entry_hash matches. Detects changes and gaps within the stored chain.
        Detecting tail truncation requires an independently retained checkpoint."""
        rows = list(
            self.session.execute(
                select(db.InvestigationActionRow)
                .where(db.InvestigationActionRow.organization_id == organization_id)
                .order_by(db.InvestigationActionRow.chain_seq.asc())
            )
            .scalars()
            .all()
        )
        prev = ""
        for i, row in enumerate(rows, start=1):
            if row.chain_seq != i:
                return False
            if row.prev_hash != prev:
                return False
            if row.entry_hash != self._entry_hash(prev, row):
                return False
            prev = row.entry_hash
        return True

    def incident_actions(
        self, incident_id: str, organization_id: str
    ) -> List[db.InvestigationActionRow]:
        stmt = (
            select(db.InvestigationActionRow)
            .where(
                db.InvestigationActionRow.incident_id == incident_id,
                db.InvestigationActionRow.organization_id == organization_id,
            )
            .order_by(db.InvestigationActionRow.timestamp.asc())
        )
        return list(self.session.execute(stmt).scalars().all())
