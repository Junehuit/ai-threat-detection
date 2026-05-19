"""Orchestrate feature extraction, rules, and anomaly scoring."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from app.models.db import Alert, DetectionRule, SecurityEvent, ThreatFinding
from app.services.anomaly_model import AnomalyScorer
from app.services.feature_extractor import extract_features
from app.services.rule_engine import evaluate_rules

_scorer = AnomalyScorer()


def get_scorer() -> AnomalyScorer:
    return _scorer


def _severity_rank(s: str) -> int:
    order = {"low": 0, "medium": 1, "high": 2, "critical": 3}
    return order.get(s, 1)


def _max_severity(a: str, b: str) -> str:
    inv = {0: "low", 1: "medium", 2: "high", 3: "critical"}
    return inv[max(_severity_rank(a), _severity_rank(b))]


def analyze_event(db: Session, event: SecurityEvent, scorer: AnomalyScorer | None = None) -> list[ThreatFinding]:
    scorer = scorer or _scorer
    payload = dict(event.payload_json or {})
    feature_dict, vector = extract_features(event.event_type, payload)
    rules = db.scalars(select(DetectionRule).where(DetectionRule.enabled.is_(True))).all()
    hits = evaluate_rules(list(rules), event.event_type, payload)
    anomaly = scorer.score_vector(vector)

    db.execute(delete(ThreatFinding).where(ThreatFinding.event_id == event.id))

    findings: list[ThreatFinding] = []
    combined_severity = "low"
    rule_confidence = 0.0
    if hits:
        for h in hits:
            combined_severity = _max_severity(combined_severity, h.rule.severity)
            rule_confidence = max(rule_confidence, 0.88)

    anomaly_conf = float(anomaly["confidence"]) if anomaly.get("is_anomaly") else 0.0
    if hits and anomaly.get("is_anomaly"):
        ftype = "hybrid"
        title = "Correlated rule + behavioral anomaly"
        rule_names = ", ".join(h.rule.name for h in hits)
        detail = (
            f"Matched rule(s): {rule_names}. IsolationForest anomaly "
            f"(raw={anomaly.get('raw_score')})."
        )
        severity = _max_severity(combined_severity, "high" if anomaly_conf > 0.7 else "medium")
        confidence = min(1.0, max(rule_confidence, anomaly_conf) * 1.05)
        findings.append(
            ThreatFinding(
                id=str(uuid.uuid4()),
                event_id=event.id,
                finding_type=ftype,
                title=title,
                detail=detail,
                confidence=round(confidence, 4),
                severity=severity,
                rule_id=hits[0].rule.id,
                features_json={**feature_dict, "anomaly": anomaly},
                model_score=float(anomaly.get("raw_score", 0.0)),
            )
        )
    elif hits:
        for h in hits:
            findings.append(
                ThreatFinding(
                    id=str(uuid.uuid4()),
                    event_id=event.id,
                    finding_type="rule_match",
                    title=f"Rule: {h.rule.name}",
                    detail=f"{h.matched_on}: {(h.excerpt or '')[:500]}",
                    confidence=0.9,
                    severity=h.rule.severity,
                    rule_id=h.rule.id,
                    features_json={**feature_dict, "anomaly": anomaly},
                    model_score=float(anomaly.get("raw_score", 0.0)),
                )
            )
    elif anomaly.get("is_anomaly"):
        findings.append(
            ThreatFinding(
                id=str(uuid.uuid4()),
                event_id=event.id,
                finding_type="anomaly",
                title="Behavioral anomaly (unsupervised)",
                detail=f"IsolationForest flagged this event (score={anomaly.get('raw_score')}).",
                confidence=anomaly_conf,
                severity="high" if anomaly_conf >= 0.72 else "medium",
                rule_id=None,
                features_json={**feature_dict, "anomaly": anomaly},
                model_score=float(anomaly.get("raw_score", 0.0)),
            )
        )

    if not findings:
        findings.append(
            ThreatFinding(
                id=str(uuid.uuid4()),
                event_id=event.id,
                finding_type="informational",
                title="No threat indicators",
                detail="Event passed rules and baseline anomaly model.",
                confidence=round(1.0 - min(0.5, anomaly_conf), 4),
                severity="low",
                rule_id=None,
                features_json={**feature_dict, "anomaly": anomaly},
                model_score=float(anomaly.get("raw_score", 0.0)),
            )
        )

    for f in findings:
        db.add(f)
    db.flush()

    for f in findings:
        if f.severity in ("high", "critical") or f.confidence >= 0.85:
            if f.title == "No threat indicators":
                continue
            db.add(
                Alert(
                    id=str(uuid.uuid4()),
                    finding_id=f.id,
                    status="open",
                )
            )

    event.analyzed_at = datetime.now(timezone.utc)
    db.commit()
    db.refresh(event)
    return findings
