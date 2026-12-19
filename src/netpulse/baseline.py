"""Normal traffic baseline learning, persistence, and loading."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
import json
from pathlib import Path
from typing import Any, Iterable, Optional

import numpy as np

from netpulse.config import DEFAULT_MONITORED_FEATURES
from netpulse.models import WindowFeatures


@dataclass(slots=True)
class FeatureBaseline:
    """Learned statistical summary for a single traffic feature."""

    feature: str
    count: int
    mean: float
    std: float
    median: float
    mad: float
    min_val: float
    max_val: float

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "FeatureBaseline":
        return cls(**data)


@dataclass
class TrafficBaseline:
    """Normal traffic statistical baseline trained exclusively on benign captures."""

    window_seconds: float
    sample_count: int
    created_at: str
    source: str
    features: dict[str, FeatureBaseline] = field(default_factory=dict)
    metadata: dict[str, Any] = field(default_factory=dict)

    def save(self, path: str | Path) -> Path:
        out_path = Path(path)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "window_seconds": self.window_seconds,
            "sample_count": self.sample_count,
            "created_at": self.created_at,
            "source": self.source,
            "features": {k: v.to_dict() for k, v in self.features.items()},
            "metadata": self.metadata,
        }
        out_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        return out_path

    @classmethod
    def load(cls, path: str | Path) -> "TrafficBaseline":
        in_path = Path(path)
        if not in_path.exists():
            raise FileNotFoundError(f"Baseline file not found: {in_path}")
        payload = json.loads(in_path.read_text(encoding="utf-8"))
        features = {
            k: FeatureBaseline.from_dict(v)
            for k, v in (payload.get("features") or {}).items()
        }
        return cls(
            window_seconds=float(payload["window_seconds"]),
            sample_count=int(payload["sample_count"]),
            created_at=str(payload["created_at"]),
            source=str(payload.get("source", "unknown")),
            features=features,
            metadata=dict(payload.get("metadata") or {}),
        )


def fit_baseline(
    windows: Iterable[WindowFeatures],
    feature_names: Optional[list[str]] = None,
    window_seconds: float = 10.0,
    source: str = "benign_capture",
    metadata: Optional[dict[str, Any]] = None,
) -> TrafficBaseline:
    """Compute mean, standard deviation, median, and MAD from benign windows."""
    win_list = list(windows)
    if not win_list:
        raise ValueError("Cannot fit baseline on an empty list of traffic windows")

    selected = feature_names or list(DEFAULT_MONITORED_FEATURES)
    feature_stats: dict[str, FeatureBaseline] = {}

    for feat in selected:
        values: list[float] = []
        for win in win_list:
            if not hasattr(win, feat):
                raise ValueError(f"Unknown feature name in baseline fitting: '{feat}'")
            val = float(getattr(win, feat))
            if np.isfinite(val):
                values.append(val)

        if not values:
            continue

        arr = np.asarray(values, dtype=np.float64)
        mean = float(np.mean(arr))
        std = float(np.std(arr, ddof=1)) if len(arr) >= 2 else 0.0
        median = float(np.median(arr))
        mad = float(np.median(np.abs(arr - median)))

        feature_stats[feat] = FeatureBaseline(
            feature=feat,
            count=len(arr),
            mean=mean,
            std=std,
            median=median,
            mad=mad,
            min_val=float(np.min(arr)),
            max_val=float(np.max(arr)),
        )

    return TrafficBaseline(
        window_seconds=window_seconds,
        sample_count=len(win_list),
        created_at=datetime.now(timezone.utc).isoformat(),
        source=source,
        features=feature_stats,
        metadata=metadata or {},
    )
