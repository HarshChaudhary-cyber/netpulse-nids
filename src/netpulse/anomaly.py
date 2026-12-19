"""Explainable Z-score and optional Median/MAD anomaly scoring."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

from netpulse.baseline import FeatureBaseline, TrafficBaseline
from netpulse.models import FeatureScore, WindowFeatures

# Rate, volume, diversity, and TCP control-flag surges are upward anomalies.
# Inter-arrival timing metrics can deviate abnormally in either direction (too fast or bursty).
TWO_SIDED_FEATURES = {"iat_mean", "iat_std"}
MODIFIED_Z_CONSTANT = 0.6744897501960817  # Normal consistency constant for MAD


@dataclass(slots=True)
class AnomalyEvaluation:
    """Result of scoring one traffic window against a learned baseline."""

    window: WindowFeatures
    is_anomalous: bool
    max_z_score: float
    anomalous_features: list[FeatureScore]
    all_scores: list[FeatureScore]
    reasons: list[str]


class ZScoreDetector:
    """Explainable statistical anomaly detector using z = (x - mu) / sigma."""

    def __init__(
        self,
        baseline: TrafficBaseline,
        z_threshold: float = 3.0,
        min_windows: int = 5,
        zero_std_epsilon: float = 1e-6,
        fallback_std: float = 1.0,
        monitored_features: Optional[list[str]] = None,
        enable_mad_comparison: bool = True,
    ) -> None:
        if z_threshold <= 0:
            raise ValueError("z_threshold must be positive")
        self.baseline = baseline
        self.z_threshold = z_threshold
        self.min_windows = min_windows
        self.zero_std_epsilon = zero_std_epsilon
        self.fallback_std = max(fallback_std, 1e-6)
        self.monitored_features = monitored_features or list(baseline.features.keys())
        self.enable_mad_comparison = enable_mad_comparison

    def _compute_mad_z(self, observed: float, fb: FeatureBaseline) -> Optional[float]:
        if not self.enable_mad_comparison:
            return None
        if fb.mad <= self.zero_std_epsilon:
            if abs(observed - fb.median) <= self.zero_std_epsilon:
                return 0.0
            return MODIFIED_Z_CONSTANT * (observed - fb.median) / self.fallback_std
        return MODIFIED_Z_CONSTANT * (observed - fb.median) / fb.mad

    def score_feature(self, feature: str, observed: float) -> FeatureScore:
        fb = self.baseline.features.get(feature)
        if fb is None:
            return FeatureScore(
                feature=feature,
                observed=observed,
                baseline_mean=None,
                baseline_std=None,
                z_score=None,
                abs_z_score=None,
                mad_z_score=None,
                status="missing_feature",
                note=f"Feature '{feature}' is absent from the baseline.",
            )

        if fb.count < self.min_windows:
            return FeatureScore(
                feature=feature,
                observed=observed,
                baseline_mean=fb.mean,
                baseline_std=fb.std,
                z_score=None,
                abs_z_score=None,
                mad_z_score=None,
                status="insufficient_baseline",
                note=f"Baseline has {fb.count} windows (< min_windows={self.min_windows}).",
            )

        mad_z = self._compute_mad_z(observed, fb)
        two_sided = feature in TWO_SIDED_FEATURES

        if fb.std <= self.zero_std_epsilon:
            if abs(observed - fb.mean) <= self.zero_std_epsilon:
                return FeatureScore(
                    feature=feature,
                    observed=observed,
                    baseline_mean=fb.mean,
                    baseline_std=fb.std,
                    z_score=0.0,
                    abs_z_score=0.0,
                    mad_z_score=mad_z,
                    status="normal",
                    note="Baseline std is 0; observed equals baseline mean.",
                )
            z = (observed - fb.mean) / self.fallback_std
            abs_z = abs(z)
            triggered = (abs_z >= self.z_threshold) if two_sided else (z >= self.z_threshold)
            return FeatureScore(
                feature=feature,
                observed=observed,
                baseline_mean=fb.mean,
                baseline_std=fb.std,
                z_score=round(z, 4),
                abs_z_score=round(abs_z, 4),
                mad_z_score=round(mad_z, 4) if mad_z is not None else None,
                status="anomalous" if triggered else "zero_std_deviation",
                note=(
                    f"Zero baseline std (mean={fb.mean:.3f}); scored using "
                    f"fallback_std={self.fallback_std:.3f}."
                ),
            )

        z = (observed - fb.mean) / fb.std
        abs_z = abs(z)
        triggered = (abs_z >= self.z_threshold) if two_sided else (z >= self.z_threshold)
        return FeatureScore(
            feature=feature,
            observed=observed,
            baseline_mean=fb.mean,
            baseline_std=fb.std,
            z_score=round(z, 4),
            abs_z_score=round(abs_z, 4),
            mad_z_score=round(mad_z, 4) if mad_z is not None else None,
            status="anomalous" if triggered else "normal",
            note=(
                f"{'Two-sided' if two_sided else 'Upper-tail'} Z-score against "
                f"mu={fb.mean:.3f}, sigma={fb.std:.3f}."
            ),
        )

    def evaluate_window(self, window: WindowFeatures) -> AnomalyEvaluation:
        all_scores: list[FeatureScore] = []
        anomalous: list[FeatureScore] = []
        reasons: list[str] = []
        max_z = 0.0

        for feat in self.monitored_features:
            if not hasattr(window, feat):
                all_scores.append(
                    FeatureScore(
                        feature=feat,
                        observed=0.0,
                        baseline_mean=None,
                        baseline_std=None,
                        z_score=None,
                        abs_z_score=None,
                        mad_z_score=None,
                        status="missing_feature",
                        note=f"WindowFeatures has no attribute '{feat}'.",
                    )
                )
                continue

            observed = float(getattr(window, feat))
            score = self.score_feature(feat, observed)
            all_scores.append(score)

            if score.abs_z_score is not None and score.abs_z_score > max_z:
                max_z = score.abs_z_score

            if score.status == "anomalous":
                anomalous.append(score)
                mad_info = (
                    f", mad_z={score.mad_z_score:.2f}"
                    if score.mad_z_score is not None
                    else ""
                )
                reasons.append(
                    f"{feat}={observed:.2f} deviated from baseline "
                    f"mean={score.baseline_mean:.2f} (std={score.baseline_std:.2f}, "
                    f"z={score.z_score:.2f}{mad_info}, threshold={self.z_threshold:.2f})"
                )

        return AnomalyEvaluation(
            window=window,
            is_anomalous=len(anomalous) > 0,
            max_z_score=round(max_z, 4),
            anomalous_features=anomalous,
            all_scores=all_scores,
            reasons=reasons,
        )
