from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.database import get_db
from app.models.db import Alert
from app.schemas.api import AlertOut

router = APIRouter(prefix="/alerts", tags=["alerts"])


@router.get("", response_model=list[AlertOut])
def list_alerts(limit: int = 100, db: Session = Depends(get_db)):
    return db.scalars(select(Alert).order_by(Alert.updated_at.desc()).limit(limit)).all()


class AlertPatch(BaseModel):
    status: str | None = None
    assigned_to: str | None = None
    notes: str | None = None


@router.patch("/{alert_id}", response_model=AlertOut)
def update_alert(alert_id: str, body: AlertPatch, db: Session = Depends(get_db)):
    a = db.get(Alert, alert_id)
    if not a:
        raise HTTPException(status_code=404, detail="not_found")
    if body.status is not None:
        a.status = body.status
    if body.assigned_to is not None:
        a.assigned_to = body.assigned_to
    if body.notes is not None:
        a.notes = body.notes
    db.commit()
    db.refresh(a)
    return a
