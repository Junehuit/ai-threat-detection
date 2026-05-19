import uuid
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.db import DetectionRule, ModelRegistry, Source
from app.services.anomaly_model import AnomalyScorer


def ensure_seed(db: Session) -> None:
    _seed_model_registry(db)
    _seed_rules(db)
    _seed_source(db)


def _seed_source(db: Session) -> None:
    existing = db.scalars(select(Source).where(Source.name == "default")).first()
    if existing:
        return
    db.add(Source(id=str(uuid.uuid4()), name="default", metadata_json={"role": "demo"}))
    db.commit()


def _seed_model_registry(db: Session) -> None:
    existing = db.scalars(select(ModelRegistry).where(ModelRegistry.is_active.is_(True))).first()
    if existing:
        return
    scorer = AnomalyScorer()
    scorer.ensure_trained()
    artifact = scorer._artifact_path  # noqa: SLF001
    rel = str(artifact) if artifact else None
    db.add(
        ModelRegistry(
            id=str(uuid.uuid4()),
            name="default_iforest",
            version="1.0.0",
            algorithm="IsolationForest",
            artifact_path=rel,
            metrics_json={"contamination": 0.06, "n_estimators": 200},
            is_active=True,
        )
    )
    db.commit()


def _seed_rules(db: Session) -> None:
    if db.scalars(select(DetectionRule).limit(1)).first():
        return
    defaults: list[DetectionRule] = [
        DetectionRule(
            id=str(uuid.uuid4()),
            name="Suspicious PowerShell patterns",
            description="Common obfuscation and encoded command indicators",
            rule_type="pattern",
            definition_json={
                "regex": r"(invoke|iex|bypass|hidden|nop|encodedcommand|frombase64)",
                "ignore_case": True,
            },
            severity="high",
            enabled=True,
        ),
        DetectionRule(
            id=str(uuid.uuid4()),
            name="Known abuse ports",
            description="Matches selected high-signal ports often abused for C2 or tunnels",
            rule_type="ioc_list",
            definition_json={"field": "dst_port", "values": ["4444", "1337", "6666"]},
            severity="medium",
            enabled=True,
        ),
        DetectionRule(
            id=str(uuid.uuid4()),
            name="Brute-force spike",
            description="Many failures from a single principal in one event",
            rule_type="threshold",
            definition_json={"field": "failed_attempts", "op": ">=", "value": 8},
            severity="high",
            enabled=True,
        ),
        DetectionRule(
            id=str(uuid.uuid4()),
            name="Credential dumping keyword",
            rule_type="pattern",
            definition_json={
                "regex": r"(procdump|mimikatz|sekurlsa|lsass\.dmp)",
                "ignore_case": True,
            },
            severity="critical",
            enabled=True,
        ),
    ]
    for r in defaults:
        db.add(r)
    db.commit()
