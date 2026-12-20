"""Attack-specific detection engine and ARP anomaly monitoring."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from typing import Iterable, Optional
import uuid

from netpulse.anomaly import AnomalyEvaluation, ZScoreDetector
from netpulse.config import ArpSpoofingConfig, DetectorsConfig, PortScanConfig, SynFloodConfig
from netpulse.models import Alert, ParsedPacket, WindowFeatures


def _score_lookup(eval_res: Optional[AnomalyEvaluation], feature: str) -> Optional[float]:
    if eval_res is None:
        return None
    for s in eval_res.all_scores:
        if s.feature == feature:
            return s.z_score
    return None


def detect_port_scan(
    window: WindowFeatures,
    cfg: PortScanConfig,
    anomaly_eval: Optional[AnomalyEvaluation] = None,
) -> Optional[Alert]:
    """Detect port-scan-like behavior from port diversity, SYN rate, and failed handshakes."""
    if not cfg.enabled:
        return None

    ports_z = _score_lookup(anomaly_eval, "unique_dst_ports")
    syn_z = _score_lookup(anomaly_eval, "tcp_syn_count")

    high_port_diversity = window.unique_dst_ports >= cfg.min_unique_dst_ports
    sufficient_syns = (
        window.tcp_syn_count >= cfg.min_syn_count
        or window.tcp_conn_attempts >= cfg.min_syn_count
    )
    low_completion = (
        window.tcp_conn_attempts == 0
        or window.tcp_completion_ratio <= cfg.max_completion_ratio
    )
    z_supported = (
        (ports_z is not None and ports_z >= cfg.min_z_score)
        or (syn_z is not None and syn_z >= cfg.min_z_score)
    )

    # Require structural port-scan evidence AND either baseline Z-score confirmation
    # or strong port-diversity without baseline when Z-scores are unavailable.
    baseline_available = ports_z is not None or syn_z is not None
    if not (high_port_diversity and sufficient_syns and low_completion):
        return None
    if baseline_available and not z_supported:
        return None

    reasons = [
        f"High destination port diversity: {window.unique_dst_ports} unique ports "
        f"(threshold >= {cfg.min_unique_dst_ports})",
        f"SYN / connection attempts: {window.tcp_syn_count} SYNs, "
        f"{window.tcp_conn_attempts} tracked attempts",
        f"Low handshake completion ratio: {window.tcp_completion_ratio:.2f} "
        f"({window.tcp_completed_handshakes}/{window.tcp_conn_attempts} completed)",
    ]
    if ports_z is not None:
        reasons.append(f"unique_dst_ports Z-score={ports_z:.2f} (threshold >= {cfg.min_z_score:.2f})")
    if syn_z is not None:
        reasons.append(f"tcp_syn_count Z-score={syn_z:.2f}")

    severity = "high" if window.unique_dst_ports >= cfg.min_unique_dst_ports * 2 else "medium"
    return Alert(
        alert_id=f"np-{uuid.uuid4().hex[:10]}",
        timestamp=window.window_end,
        window_start=window.window_start,
        window_end=window.window_end,
        src_ip=window.src_ip,
        category="port_scan",
        severity=severity,
        reasons=reasons,
        confidence_note=(
            "Port-scan indicator based on port diversity, SYN behavior, incomplete handshakes, "
            "and statistical deviation; threshold crossing alone does not prove malicious intent."
        ),
        feature_scores=[s.to_dict() for s in anomaly_eval.all_scores] if anomaly_eval else [],
        metadata={
            "unique_dst_ports": window.unique_dst_ports,
            "dst_ports_sample": window.dst_ports_sample,
            "dst_ips_sample": window.dst_ips_sample,
            "tcp_syn_count": window.tcp_syn_count,
            "tcp_conn_attempts": window.tcp_conn_attempts,
            "tcp_completed_handshakes": window.tcp_completed_handshakes,
            "tcp_completion_ratio": round(window.tcp_completion_ratio, 4),
            "min_unique_dst_ports": cfg.min_unique_dst_ports,
            "window_seconds": round(window.window_end - window.window_start, 2),
        },
    )


def detect_syn_flood(
    window: WindowFeatures,
    cfg: SynFloodConfig,
    window_seconds: float,
    anomaly_eval: Optional[AnomalyEvaluation] = None,
) -> Optional[Alert]:
    """Detect SYN-flood-like behavior from SYN rate, incomplete handshakes, and Z-score."""
    if not cfg.enabled or window_seconds <= 0:
        return None

    syn_per_sec = window.tcp_syn_count / window_seconds
    syn_z = _score_lookup(anomaly_eval, "tcp_syn_count")

    high_syn_rate = syn_per_sec >= cfg.min_syn_per_sec
    high_syn_count = window.tcp_syn_count >= cfg.min_syn_count
    low_completion = (
        window.tcp_conn_attempts > 0
        and window.tcp_completion_ratio <= cfg.max_completion_ratio
    )
    baseline_available = syn_z is not None
    z_supported = syn_z is not None and syn_z >= cfg.min_z_score

    if not (high_syn_rate and high_syn_count and low_completion):
        return None
    if baseline_available and not z_supported:
        return None

    reasons = [
        f"Elevated SYN rate: {syn_per_sec:.2f} SYN/s ({window.tcp_syn_count} SYNs in {window_seconds:.1f}s)",
        f"Incomplete TCP handshakes: {window.tcp_incomplete_handshakes}/{window.tcp_conn_attempts} "
        f"(completion_ratio={window.tcp_completion_ratio:.2f} <= {cfg.max_completion_ratio:.2f})",
    ]
    if syn_z is not None:
        reasons.append(f"tcp_syn_count Z-score={syn_z:.2f} (threshold >= {cfg.min_z_score:.2f})")

    severity = "high" if syn_per_sec >= cfg.min_syn_per_sec * 2 else "medium"
    return Alert(
        alert_id=f"np-{uuid.uuid4().hex[:10]}",
        timestamp=window.window_end,
        window_start=window.window_start,
        window_end=window.window_end,
        src_ip=window.src_ip,
        category="syn_flood",
        severity=severity,
        reasons=reasons,
        confidence_note=(
            "SYN-flood indicator based on SYN packet rate, incomplete handshake ratio, "
            "and statistical baseline deviation; inspect target service logs to confirm."
        ),
        feature_scores=[s.to_dict() for s in anomaly_eval.all_scores] if anomaly_eval else [],
        metadata={
            "syn_per_sec": round(syn_per_sec, 4),
            "tcp_syn_count": window.tcp_syn_count,
            "tcp_conn_attempts": window.tcp_conn_attempts,
            "tcp_completed_handshakes": window.tcp_completed_handshakes,
            "tcp_incomplete_handshakes": window.tcp_incomplete_handshakes,
            "tcp_completion_ratio": round(window.tcp_completion_ratio, 4),
            "window_seconds": round(window_seconds, 2),
            "dst_ips_sample": window.dst_ips_sample,
        },
    )


@dataclass
class ArpSpoofingMonitor:
    """Monitors ARP packets for IP-to-MAC mapping changes and conflicting replies."""

    cfg: ArpSpoofingConfig = field(default_factory=ArpSpoofingConfig)
    ip_to_mac_history: dict[str, list[str]] = field(default_factory=lambda: defaultdict(list))

    def process_packets(self, packets: Iterable[ParsedPacket]) -> list[Alert]:
        if not self.cfg.enabled:
            return []

        alerts: list[Alert] = []
        for pkt in packets:
            if pkt.protocol != "ARP" or not pkt.arp_psrc or not pkt.arp_hwsrc:
                continue
            # Ignore 0.0.0.0 ARP probes (RFC 5227 DAD probes).
            if pkt.arp_psrc == "0.0.0.0":
                continue

            ip = pkt.arp_psrc
            mac = pkt.arp_hwsrc.lower()
            reasons: list[str] = []

            if (
                self.cfg.alert_on_gratuitous_conflict
                and pkt.src_mac
                and pkt.src_mac.lower() != mac
            ):
                reasons.append(
                    f"Ethernet source MAC ({pkt.src_mac.lower()}) conflicts with ARP sender MAC ({mac}) for {ip}"
                )

            history = self.ip_to_mac_history[ip]
            if not history:
                history.append(mac)
            elif history[-1] != mac:
                if self.cfg.alert_on_mac_change:
                    reasons.append(
                        f"ARP IP-to-MAC mapping changed for {ip}: {history[-1]} -> {mac}"
                    )
                history.append(mac)

            if reasons:
                alerts.append(
                    Alert(
                        alert_id=f"np-{uuid.uuid4().hex[:10]}",
                        timestamp=pkt.timestamp,
                        window_start=pkt.timestamp,
                        window_end=pkt.timestamp,
                        src_ip=ip,
                        category="arp_spoofing_indicator",
                        severity="medium",
                        reasons=reasons,
                        confidence_note=(
                            "Suspicious ARP indicator (mapping change or conflicting MAC claim). "
                            "May reflect ARP spoofing or legitimate NIC replacement/failover unless independently verified."
                        ),
                        metadata={
                            "ip": ip,
                            "observed_mac": mac,
                            "observed_mac_history": sorted(set(history)),
                            "arp_op": pkt.arp_op,
                        },
                    )
                )
        return alerts


class DetectionEngine:
    """Coordinates statistical Z-score detection and attack-specific detectors."""

    def __init__(
        self,
        zscore_detector: Optional[ZScoreDetector],
        detectors_cfg: DetectorsConfig,
        window_seconds: float = 10.0,
    ) -> None:
        self.zscore_detector = zscore_detector
        self.detectors_cfg = detectors_cfg
        self.window_seconds = window_seconds
        self.arp_monitor = ArpSpoofingMonitor(detectors_cfg.arp_spoofing)

    def analyze(
        self,
        windows: Iterable[WindowFeatures],
        packets: Optional[Iterable[ParsedPacket]] = None,
    ) -> tuple[list[Alert], list[AnomalyEvaluation]]:
        alerts: list[Alert] = []
        evaluations: list[AnomalyEvaluation] = []

        for window in windows:
            eval_res = (
                self.zscore_detector.evaluate_window(window)
                if self.zscore_detector is not None
                else None
            )
            if eval_res is not None:
                evaluations.append(eval_res)

            ps_alert = detect_port_scan(window, self.detectors_cfg.port_scan, eval_res)
            sf_alert = detect_syn_flood(
                window, self.detectors_cfg.syn_flood, self.window_seconds, eval_res
            )

            specific_fired = False
            if ps_alert is not None:
                alerts.append(ps_alert)
                specific_fired = True
            if sf_alert is not None:
                alerts.append(sf_alert)
                specific_fired = True

            if not specific_fired and eval_res is not None and eval_res.is_anomalous:
                severity = "high" if eval_res.max_z_score >= 5.0 else "medium"
                alerts.append(
                    Alert(
                        alert_id=f"np-{uuid.uuid4().hex[:10]}",
                        timestamp=window.window_end,
                        window_start=window.window_start,
                        window_end=window.window_end,
                        src_ip=window.src_ip,
                        category="statistical_anomaly",
                        severity=severity,
                        reasons=eval_res.reasons,
                        confidence_note=(
                            "Statistical deviation from benign baseline (Z-score). "
                            "A fixed Z-score threshold highlights unusual behavior, not proof of an attack."
                        ),
                        feature_scores=[s.to_dict() for s in eval_res.all_scores],
                        metadata={
                            "max_z_score": eval_res.max_z_score,
                            "anomalous_feature_count": len(eval_res.anomalous_features),
                        },
                    )
                )

        if packets is not None:
            alerts.extend(self.arp_monitor.process_packets(packets))

        return alerts, evaluations
