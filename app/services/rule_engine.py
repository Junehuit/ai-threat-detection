"""Rule-based detection (patterns, IOC lists, thresholds)."""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from app.models.db import DetectionRule


@dataclass
class RuleHit:
    rule: DetectionRule
    matched_on: str
    excerpt: str | None


def _walk_values(obj: Any, prefix: str = "") -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    if isinstance(obj, Mapping):
        for k, v in obj.items():
            p = f"{prefix}.{k}" if prefix else str(k)
            out.extend(_walk_values(v, p))
    elif isinstance(obj, (list, tuple)):
        for i, v in enumerate(obj):
            out.extend(_walk_values(v, f"{prefix}[{i}]"))
    else:
        out.append((prefix, str(obj)))
    return out


def evaluate_rules(
    rules: list[DetectionRule], event_type: str, payload: Mapping[str, Any]
) -> list[RuleHit]:
    hits: list[RuleHit] = []
    flat = _walk_values(payload)
    combined_text = " ".join(f"{k}={v}" for k, v in flat).lower()

    for rule in rules:
        if not rule.enabled:
            continue
        d = rule.definition_json or {}
        if rule.rule_type == "pattern":
            pattern = d.get("regex") or d.get("pattern")
            if not pattern:
                continue
            flags = re.IGNORECASE if d.get("ignore_case", True) else 0
            try:
                rx = re.compile(pattern, flags)
            except re.error:
                continue
            match = rx.search(combined_text) or rx.search(event_type)
            if match:
                hits.append(RuleHit(rule=rule, matched_on="pattern", excerpt=match.group(0)[:200]))
        elif rule.rule_type == "ioc_list":
            iocs = d.get("values") or d.get("iocs") or []
            field = d.get("field")
            blob = combined_text
            if field:
                blob = str(payload.get(field, "")).lower()
            for ioc in iocs:
                if not ioc:
                    continue
                s = str(ioc).lower()
                if s in blob:
                    hits.append(RuleHit(rule=rule, matched_on="ioc", excerpt=s[:200]))
                    break
        elif rule.rule_type == "threshold":
            field = d.get("field")
            op = d.get("op", ">")
            target = d.get("value")
            if field is None or target is None:
                continue
            try:
                current = float(payload.get(field))
                tgt = float(target)
            except (TypeError, ValueError):
                continue
            ok = (op == ">" and current > tgt) or (op == ">=" and current >= tgt) or (op == "<" and current < tgt) or (op == "<=" and current <= tgt)
            if ok:
                hits.append(
                    RuleHit(rule=rule, matched_on="threshold", excerpt=f"{field}={current} {op} {tgt}")
                )
    return hits
