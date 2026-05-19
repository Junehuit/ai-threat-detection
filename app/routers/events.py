import uuid

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.database import get_db
from app.models.db import SecurityEvent, Source, ThreatFinding
from app.schemas.api import AnalyzeResponse, EventCreate, EventOut, FindingOut, IngestResponse
from app.services.pipeline import analyze_event, get_scorer

router = APIRouter(prefix="/events", tags=["events"])


def _resolve_source(db: Session, source_name: str | None, source_id: str | None) -> str | None:
    if source_id:
        s = db.get(Source, source_id)
        if not s:
            raise HTTPException(status_code=400, detail="unknown_source_id")
        return source_id
    name = (source_name or "default").strip()
    row = db.scalars(select(Source).where(Source.name == name)).first()
    if row:
        return row.id
    sid = str(uuid.uuid4())
    db.add(Source(id=sid, name=name))
    db.commit()
    return sid


@router.post("/ingest", response_model=IngestResponse)
def ingest(body: EventCreate, db: Session = Depends(get_db)):
    sid = _resolve_source(db, body.source_name, body.source_id)
    event = SecurityEvent(
        id=str(uuid.uuid4()),
        source_id=sid,
        event_type=body.event_type,
        severity_hint=body.severity_hint,
        payload_json=body.payload,
    )
    db.add(event)
    db.commit()
    db.refresh(event)
    findings: list[ThreatFinding] = []
    if body.analyze:
        findings = analyze_event(db, event, get_scorer())
    return IngestResponse(event=event, findings=findings)


@router.get("", response_model=list[EventOut])
def list_events(limit: int = 50, db: Session = Depends(get_db)):
    return db.scalars(select(SecurityEvent).order_by(SecurityEvent.received_at.desc()).limit(limit)).all()


@router.get("/{event_id}", response_model=EventOut)
def get_event(event_id: str, db: Session = Depends(get_db)):
    e = db.get(SecurityEvent, event_id)
    if not e:
        raise HTTPException(status_code=404, detail="not_found")
    return e


@router.get("/{event_id}/findings", response_model=list[FindingOut])
def get_findings(event_id: str, db: Session = Depends(get_db)):
    return db.scalars(
        select(ThreatFinding).where(ThreatFinding.event_id == event_id).order_by(ThreatFinding.created_at)
    ).all()


@router.post("/{event_id}/analyze", response_model=AnalyzeResponse)
def reanalyze(event_id: str, db: Session = Depends(get_db)):
    e = db.get(SecurityEvent, event_id)
    if not e:
        raise HTTPException(status_code=404, detail="not_found")
    findings = analyze_event(db, e, get_scorer())
    return AnalyzeResponse(event_id=event_id, findings=findings)
