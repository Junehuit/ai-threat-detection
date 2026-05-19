import uuid

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.database import get_db
from app.models.db import DetectionRule
from app.schemas.api import RuleCreate, RuleOut

router = APIRouter(prefix="/rules", tags=["rules"])


@router.get("", response_model=list[RuleOut])
def list_rules(db: Session = Depends(get_db)):
    return db.scalars(select(DetectionRule).order_by(DetectionRule.name)).all()


@router.post("", response_model=RuleOut)
def create_rule(body: RuleCreate, db: Session = Depends(get_db)):
    r = DetectionRule(
        id=str(uuid.uuid4()),
        name=body.name,
        description=body.description,
        rule_type=body.rule_type,
        definition_json=body.definition_json,
        severity=body.severity,
        enabled=body.enabled,
    )
    db.add(r)
    db.commit()
    db.refresh(r)
    return r


@router.patch("/{rule_id}/toggle")
def toggle_rule(rule_id: str, db: Session = Depends(get_db)):
    r = db.get(DetectionRule, rule_id)
    if not r:
        raise HTTPException(status_code=404, detail="not_found")
    r.enabled = not r.enabled
    db.commit()
    db.refresh(r)
    return r
