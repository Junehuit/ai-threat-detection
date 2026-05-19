"""IsolationForest-based anomaly scoring (unsupervised)."""

from __future__ import annotations

import pickle
from pathlib import Path
from typing import Any

import numpy as np
from sklearn.ensemble import IsolationForest

from app.config import get_settings
from app.services.feature_extractor import FEATURE_NAMES

_TRAIN_SAMPLES = 400
_RANDOM_STATE = 42


def _synthetic_normal(rng: np.random.Generator, n: int) -> np.ndarray:
    """Generate mostly low-risk feature rows to establish a baseline."""
    rows = []
    for _ in range(n):
        rows.append(
            [
                rng.random() * 0.15,
                rng.random() * 0.2,
                rng.random() * 0.2,
                rng.random() * 0.15,
                rng.random() * 0.3 + 0.5,
                rng.random() * 0.35,
                rng.random() * 0.25,
                rng.random() * 0.15,
                rng.random() * 0.1,
                rng.random() * 0.15,
            ]
        )
    return np.array(rows, dtype=np.float64)


def _synthetic_anomaly(rng: np.random.Generator, n: int) -> np.ndarray:
    """Edge cases the forest should learn to flag."""
    rows = []
    for _ in range(n):
        rows.append(
            [
                rng.random() * 0.4 + 0.6,
                rng.random() * 0.5 + 0.3,
                rng.random() * 0.3 + 0.5,
                rng.random() * 0.4 + 0.4,
                rng.random() * 0.2,
                rng.random() * 0.35 + 0.55,
                rng.random() * 0.4 + 0.4,
                rng.random() * 0.4 + 0.45,
                rng.random() * 0.5 + 0.3,
                rng.random() * 0.5 + 0.35,
            ]
        )
    return np.array(rows, dtype=np.float64)


class AnomalyScorer:
    def __init__(self) -> None:
        self._model: IsolationForest | None = None
        self._artifact_path: Path | None = None

    def ensure_trained(self) -> None:
        if self._model is not None:
            return
        settings = get_settings()
        artifact_dir = settings.project_root / "data" / "models"
        artifact_dir.mkdir(parents=True, exist_ok=True)
        path = artifact_dir / "iforest_default.pkl"
        self._artifact_path = path
        if path.is_file():
            with path.open("rb") as f:
                self._model = pickle.load(f)
            return
        rng = np.random.default_rng(_RANDOM_STATE)
        x_normal = _synthetic_normal(rng, _TRAIN_SAMPLES)
        x_bad = _synthetic_anomaly(rng, max(20, _TRAIN_SAMPLES // 20))
        x = np.vstack([x_normal, x_bad])
        model = IsolationForest(
            n_estimators=200,
            contamination=0.06,
            random_state=_RANDOM_STATE,
            n_jobs=-1,
        )
        model.fit(x)
        self._model = model
        with path.open("wb") as f:
            pickle.dump(model, f)

    def score_vector(self, vector: list[float]) -> dict[str, Any]:
        self.ensure_trained()
        assert self._model is not None
        x = np.array([vector], dtype=np.float64)
        pred = int(self._model.predict(x)[0])
        raw = float(self._model.score_samples(x)[0])
        decision_anomaly = pred == -1
        normalized = float(1.0 / (1.0 + np.exp(raw)))
        confidence = round(
            min(1.0, max(0.0, 0.5 + (0.5 - normalized) * (2.0 if decision_anomaly else 0.8))),
            4,
        )
        top = sorted(zip(FEATURE_NAMES, vector, strict=True), key=lambda t: t[1], reverse=True)[:4]
        return {
            "is_anomaly": decision_anomaly,
            "raw_score": round(raw, 6),
            "confidence": confidence,
            "top_features": [{"name": n, "value": float(v)} for n, v in top],
        }
