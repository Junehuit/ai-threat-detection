"""Numeric + categorical features for ML and explainability."""

from __future__ import annotations

import math
import re
from collections.abc import Mapping
from typing import Any

FEATURE_NAMES: list[str] = [
    "failed_login_flag",
    "admin_action_flag",
    "off_hours_flag",
    "rare_country_flag",
    "encrypted_channel_flag",
    "payload_entropy",
    "path_depth",
    "shell_metachar_density",
    "unusual_port_flag",
    "high_volume_flag",
]


def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    freq: dict[str, int] = {}
    for ch in text:
        freq[ch] = freq.get(ch, 0) + 1
    ent = 0.0
    ln = len(text)
    for c in freq.values():
        p = c / ln
        ent -= p * math.log2(p)
    return round(ent, 4)


def _shell_meta_density(s: str) -> float:
    if not s:
        return 0.0
    meta = len(re.findall(r"[;&|`$()<>]", s))
    return round(min(1.0, meta / max(len(s), 1) * 10), 4)


def extract_features(event_type: str, payload: Mapping[str, Any]) -> tuple[dict[str, Any], list[float]]:
    """Return explainable feature dict and aligned numeric vector for sklearn."""
    p = dict(payload)
    user = str(p.get("user", "") or "")
    action = str(p.get("action", "") or "")
    source_ip = str(p.get("source_ip", "") or "")
    path = str(p.get("path", "") or p.get("file_path", "") or "")
    cmd = str(p.get("command_line", "") or p.get("cmd", "") or "")
    raw = str(p.get("raw", "") or "")
    blob = " ".join([user, action, path, cmd, raw])

    failed_login = 1.0 if p.get("login_failed") is True or p.get("status") == "failure" else 0.0
    admin_action = 1.0 if any(x in action.lower() for x in ("admin", "delegate", "role")) else 0.0
    off_hours = 1.0 if p.get("off_hours") is True else 0.0
    rare_country = 1.0 if p.get("geo_risk") in ("high", "rare") else 0.0
    encrypted = 1.0 if p.get("tls") is True or str(p.get("scheme", "")).lower() == "https" else 0.0

    entropy = _shannon_entropy(blob[:4000])
    depth = float(path.count("/")) if path else 0.0
    shell_d = _shell_meta_density(cmd or raw)

    port = int(p.get("dst_port", 0) or 0)
    unusual_port = 1.0 if port and port not in (80, 443, 22, 53, 123) and port < 1024 else 0.0
    if port in (4444, 1337, 6666, 8080, 8443):
        unusual_port = 1.0

    bytes_in = float(p.get("bytes_in", 0) or 0)
    high_vol = 1.0 if bytes_in > 5_000_000 else 0.0

    feature_dict = {
        "event_type": event_type,
        "failed_login_flag": bool(failed_login),
        "admin_action_flag": bool(admin_action),
        "off_hours_flag": bool(off_hours),
        "rare_country_flag": bool(rare_country),
        "encrypted_channel_flag": bool(encrypted),
        "payload_entropy": entropy,
        "path_depth": depth,
        "shell_metachar_density": shell_d,
        "unusual_port_flag": bool(unusual_port),
        "high_volume_flag": bool(high_vol),
    }

    vector = [
        failed_login,
        admin_action,
        off_hours,
        rare_country,
        encrypted,
        min(entropy / 8.0, 1.0),
        min(depth / 12.0, 1.0),
        shell_d,
        unusual_port,
        high_vol,
    ]
    return feature_dict, vector
