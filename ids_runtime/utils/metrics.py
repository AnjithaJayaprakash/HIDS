"""
System Metrics Collection
Monitors CPU, memory, network, and detection statistics
"""
import logging
import threading
import time
from collections import deque
from datetime import datetime, timedelta, timezone
from typing import Dict, Any, Optional

# Indian Standard Time (IST = UTC+5:30)
IST = timezone(timedelta(hours=5, minutes=30))

try:
    import psutil
    PSUTIL_AVAILABLE = True
except ImportError:
    PSUTIL_AVAILABLE = False


class MetricsCollector:
    """Collects system and detection metrics"""
    
    def __init__(self, history_size: int = 3600):  # 1 hour at 1/sec
        """
        Initialize metrics collector
        
        Args:
            history_size: Number of metric snapshots to keep
        """
        self.logger = logging.getLogger(__name__)
        self.history_size = history_size
        self.psutil_available = PSUTIL_AVAILABLE
        
        # Metric history (for time-series visualization)
        self.history = deque(maxlen=history_size)
        
        # Current metrics
        self.current_metrics = {
            'timestamp': datetime.now(IST).isoformat(),
            'cpu_percent': 0.0,
            'memory_mb': 0.0,
            'memory_percent': 0.0,
            'network_packets_captured': 0,
            'network_bytes_captured': 0,
            'packets_per_sec': 0.0,
            'flows_active': 0,
            'flows_processed': 0,
            # Back-compat key: historically used for "alerts generated".
            # New semantics: confirmed attacks only.
            'alerts_generated': 0,
            'confirmed_attacks': 0,
            # Back-compat aggregate (Unusual + Suspicious)
            'anomalous_flows_observed': 0,
            # New: split for calmer UI and clearer semantics
            'unusual_flows_observed': 0,
            'suspicious_flows_observed': 0,
            'detection_latency_ms': 0.0,
            'feature_extraction_latency_ms': 0.0,
            'inference_latency_ms': 0.0,
            'explanation_latency_ms': 0.0,
            # Last-seen detection snapshot (for user-facing dashboard)
            'ae_last_reconstruction_error': None,
            'ae_last_percentile': None,
            'ae_last_band': None,
            'ae_last_traffic_state': None,
            'last_attack_type': None,
            'last_confidence': None,
            'last_src_ip': None,
            'last_dst_ip': None,
            'last_dst_domain': None,
            'uptime_seconds': 0.0
        }
        
        # Detection statistics (semantics redesigned)
        self.detection_stats = {
            # AE traffic states
            'traffic_state_counts': {
                'Normal': 0,
                'Unusual': 0,
                'Suspicious': 0,
            },

            # AE-only observation metric (Unusual + Suspicious)
            'anomalous_flows_observed': 0,

            # New: split counters to avoid conflating mild vs rare observations
            'unusual_flows_observed': 0,
            'suspicious_flows_observed': 0,

            # Classifier / attack metrics
            'suspicious_flows_classified': 0,
            'confirmed_attacks': 0,
            'attack_classifications': {
                'DDoS': 0,
                'DoS': 0,
                'Port Scan': 0,
                'Bot': 0,
                'Brute Force': 0,
                'Web Attack': 0,
                'Infiltration': 0,
                'Heartbleed': 0,
                'Other': 0
            },
            'confidence_distribution': {
                'high': 0,      # > 0.8
                'medium': 0,    # 0.5 - 0.8
                'low': 0        # < 0.5
            },
            'avg_classification_confidence_attacks': 0.0,
        }

        # Review queue (AE-only): Suspicious traffic that the classifier did NOT
        # confirm as an attack. This is NOT an alert, but is useful for triage.
        self.review_flows = deque(maxlen=200)

        # Rolling confidence accumulator (attacks only)
        self._attack_conf_sum = 0.0
        self._attack_conf_count = 0
        
        # Counters for latency tracking
        self.latency_samples = {
            'detection': deque(maxlen=100),
            'feature_extraction': deque(maxlen=100),
            'inference': deque(maxlen=100),
            'explanation': deque(maxlen=100)
        }
        
        # Process tracking
        self.process = psutil.Process() if PSUTIL_AVAILABLE else None
        self.start_time = datetime.now(IST)

        # For packets/sec
        self._last_packet_total = 0
        self._last_packet_ts = None
        
        # Thread safety
        self.lock = threading.RLock()
        
        # Monitoring thread
        self.monitoring = False
        self.monitor_thread = None
        
        if not PSUTIL_AVAILABLE:
            self.logger.warning("psutil not available - system metrics will be limited")
    
    def start_monitoring(self, interval_seconds: float = 1.0):
        """Start background metrics collection"""
        if self.monitoring:
            return
        
        self.monitoring = True
        self.monitor_thread = threading.Thread(
            target=self._monitor_loop,
            args=(interval_seconds,),
            daemon=True
        )
        self.monitor_thread.start()
        self.logger.info(f"Metrics monitoring started (interval: {interval_seconds}s)")
    
    def stop_monitoring(self):
        """Stop background metrics collection"""
        self.monitoring = False
        if self.monitor_thread:
            self.monitor_thread.join(timeout=5)
        self.logger.info("Metrics monitoring stopped")
    
    def _monitor_loop(self, interval_seconds: float):
        """Background monitoring loop"""
        while self.monitoring:
            try:
                self._collect_system_metrics()
                self.history.append(dict(self.current_metrics))
                time.sleep(interval_seconds)
            except Exception as e:
                self.logger.error(f"Error collecting metrics: {e}")
    
    def _collect_system_metrics(self):
        """Collect system-level metrics"""
        with self.lock:
            self.current_metrics['timestamp'] = datetime.now(IST).isoformat()
            
            # Uptime
            uptime = datetime.now(IST) - self.start_time
            self.current_metrics['uptime_seconds'] = uptime.total_seconds()

            # Packets/sec (from captured counter)
            try:
                now_ts = time.time()
                total = int(self.current_metrics.get('network_packets_captured') or 0)

                if self._last_packet_ts is None:
                    self.current_metrics['packets_per_sec'] = 0.0
                else:
                    dt = max(1e-6, now_ts - float(self._last_packet_ts))
                    delta = max(0, total - int(self._last_packet_total))
                    # If tick interval is too small (startup jitter), do not show spikes.
                    self.current_metrics['packets_per_sec'] = (float(delta) / float(dt)) if dt >= 0.25 else 0.0

                self._last_packet_total = total
                self._last_packet_ts = now_ts
            except Exception:
                self.current_metrics['packets_per_sec'] = 0.0
            
            if self.process and PSUTIL_AVAILABLE:
                try:
                    # CPU and memory
                    self.current_metrics['cpu_percent'] = self.process.cpu_percent(interval=0.1)
                    mem_info = self.process.memory_info()
                    self.current_metrics['memory_mb'] = mem_info.rss / (1024 * 1024)
                    
                    # Memory percentage
                    mem_percent = self.process.memory_percent()
                    self.current_metrics['memory_percent'] = mem_percent
                except Exception as e:
                    self.logger.debug(f"Error getting process metrics: {e}")
    
    def record_latency(self, stage: str, latency_ms: float):
        """Record latency for a processing stage"""
        if stage not in self.latency_samples:
            return
        
        with self.lock:
            self.latency_samples[stage].append(latency_ms)
            
            # Update current metrics with moving average
            if stage == 'detection':
                avg = sum(self.latency_samples[stage]) / len(self.latency_samples[stage])
                self.current_metrics['detection_latency_ms'] = avg
            elif stage == 'feature_extraction':
                avg = sum(self.latency_samples[stage]) / len(self.latency_samples[stage])
                self.current_metrics['feature_extraction_latency_ms'] = avg
            elif stage == 'inference':
                avg = sum(self.latency_samples[stage]) / len(self.latency_samples[stage])
                self.current_metrics['inference_latency_ms'] = avg
            elif stage == 'explanation':
                avg = sum(self.latency_samples[stage]) / len(self.latency_samples[stage])
                self.current_metrics['explanation_latency_ms'] = avg
    
    def record_packet_capture(self, packet_count: int = 1, byte_count: int = 0):
        """Record packet capture statistics"""
        with self.lock:
            self.current_metrics['network_packets_captured'] += packet_count
            self.current_metrics['network_bytes_captured'] += byte_count

    def record_detection_snapshot(self, *, flow: Dict[str, Any], detection: Dict[str, Any]) -> None:
        """Record last-seen detection values for UI.

        This does NOT change alert semantics; it's purely for visibility.
        """
        with self.lock:
            self.current_metrics['ae_last_reconstruction_error'] = detection.get('reconstruction_error')
            self.current_metrics['ae_last_percentile'] = detection.get('anomaly_percentile')
            self.current_metrics['ae_last_band'] = detection.get('anomaly_percentile_band')
            self.current_metrics['ae_last_traffic_state'] = detection.get('traffic_state')

            # Only update last_attack_type for CONFIRMED ATTACKS (not benign traffic)
            # This prevents the dashboard from showing "BENIGN" when attacks were detected
            is_attack = detection.get('is_attack', False)
            if is_attack:
                attack_type = detection.get('attack_type_raw') or detection.get('attack_type')
                if attack_type and attack_type.upper() != 'BENIGN':
                    self.current_metrics['last_attack_type'] = attack_type
                    self.current_metrics['last_confidence'] = detection.get('classifier_confidence') or detection.get('confidence')
                    self.current_metrics['last_src_ip'] = flow.get('src_ip')
                    self.current_metrics['last_dst_ip'] = flow.get('dst_ip')
                    self.current_metrics['last_dst_domain'] = flow.get('dst_domain')
    
    def record_flow_event(self, event: str, flow_count: int = 1):
        """Record flow-related events"""
        with self.lock:
            if event == 'active':
                self.current_metrics['flows_active'] = flow_count
            elif event == 'processed':
                self.current_metrics['flows_processed'] += flow_count
    
    def record_traffic_state(self, traffic_state: str):
        """Record AE traffic-state observation.

        Traffic State is NOT an alert. It is an observation used to monitor OOD traffic.
        """
        with self.lock:
            state = (traffic_state or 'Normal').strip().title()
            if state not in self.detection_stats['traffic_state_counts']:
                # Unknown states are treated as Suspicious for safety in counting
                state = 'Suspicious'

            self.detection_stats['traffic_state_counts'][state] += 1

            if state == 'Unusual':
                self.detection_stats['unusual_flows_observed'] += 1
                self.current_metrics['unusual_flows_observed'] += 1
                # Back-compat aggregate
                self.detection_stats['anomalous_flows_observed'] += 1
                self.current_metrics['anomalous_flows_observed'] += 1
            elif state == 'Suspicious':
                self.detection_stats['suspicious_flows_observed'] += 1
                self.current_metrics['suspicious_flows_observed'] += 1
                # Back-compat aggregate
                self.detection_stats['anomalous_flows_observed'] += 1
                self.current_metrics['anomalous_flows_observed'] += 1

    def record_suspicious_classified(self):
        """Record that a Suspicious flow proceeded to the classifier."""
        with self.lock:
            self.detection_stats['suspicious_flows_classified'] += 1

    def record_confirmed_attack(self, attack_type: str, confidence: float):
        """Record a confirmed ATTACK classification.

        This is the ONLY event that increments "Confirmed Attacks".
        """
        with self.lock:
            # Back-compat: keep alerts_generated but make it meaningfully equal confirmed attacks
            self.current_metrics['alerts_generated'] += 1
            self.current_metrics['confirmed_attacks'] += 1
            self.detection_stats['confirmed_attacks'] += 1

            at = (attack_type or 'Other').strip()
            if at in self.detection_stats['attack_classifications']:
                self.detection_stats['attack_classifications'][at] += 1
            else:
                self.detection_stats['attack_classifications']['Other'] += 1

            try:
                conf = float(confidence)
            except Exception:
                conf = 0.0

            # Confidence distribution (attacks only)
            if conf > 0.8:
                self.detection_stats['confidence_distribution']['high'] += 1
            elif conf > 0.5:
                self.detection_stats['confidence_distribution']['medium'] += 1
            else:
                self.detection_stats['confidence_distribution']['low'] += 1

            self._attack_conf_sum += conf
            self._attack_conf_count += 1
            self.detection_stats['avg_classification_confidence_attacks'] = (
                self._attack_conf_sum / max(self._attack_conf_count, 1)
            )

    def record_review_flow(self, flow_meta: Dict[str, Any], detection_result: Dict[str, Any]):
        """Record an AE-Suspicious flow that was NOT confirmed as an attack.

        This supports a human-friendly "review queue" in the web UI.
        """
        try:
            flow = dict(flow_meta or {})
            det = dict(detection_result or {})

            item = {
                'timestamp': datetime.now(IST).isoformat(),
                'flow': {
                    'src_ip': flow.get('src_ip'),
                    'dst_ip': flow.get('dst_ip'),
                    'src_port': flow.get('src_port'),
                    'dst_port': flow.get('dst_port'),
                    'protocol': flow.get('protocol'),
                },
                'detection': {
                    'traffic_state': det.get('traffic_state', 'Suspicious'),
                    'anomaly_percentile_band': det.get('anomaly_percentile_band', '—'),
                    'reconstruction_error': det.get('reconstruction_error', 0.0),
                    'rarity_score': det.get('rarity_score', det.get('anomaly_ratio', 0.0)),
                    'taxonomy_rationale': det.get('taxonomy_rationale', ''),
                    'classified': bool(det.get('classified')),
                    'verdict': det.get('verdict', 'BENIGN'),
                },
            }

            with self.lock:
                self.review_flows.appendleft(item)
        except Exception:
            return

    def get_review_flows(self, limit: int = 50) -> list:
        """Get recent AE review-queue items."""
        with self.lock:
            lim = max(0, min(int(limit or 0), 200))
            return list(self.review_flows)[:lim]
    
    def get_current_metrics(self) -> Dict[str, Any]:
        """Get current metrics snapshot"""
        with self.lock:
            return dict(self.current_metrics)
    
    def get_metrics_history(self, count: int = 100) -> list:
        """Get recent metrics history"""
        with self.lock:
            return list(self.history)[-count:]
    
    def get_statistics(self) -> Dict[str, Any]:
        """Get detection statistics"""
        with self.lock:
            return dict(self.detection_stats)
    
    def get_performance_summary(self) -> Dict[str, float]:
        """Get performance summary"""
        with self.lock:
            return {
                'cpu_percent': self.current_metrics['cpu_percent'],
                'memory_mb': self.current_metrics['memory_mb'],
                'detection_latency_ms': self.current_metrics['detection_latency_ms'],
                'feature_extraction_latency_ms': self.current_metrics['feature_extraction_latency_ms'],
                'inference_latency_ms': self.current_metrics['inference_latency_ms'],
                'explanation_latency_ms': self.current_metrics['explanation_latency_ms'],
                'alerts_per_second': (self.current_metrics['alerts_generated'] / 
                                     max(self.current_metrics['uptime_seconds'], 1))
            }
    
    def reset_statistics(self):
        """Reset all statistics (for testing)"""
        with self.lock:
            for k in self.detection_stats.get('traffic_state_counts', {}):
                self.detection_stats['traffic_state_counts'][k] = 0

            self.detection_stats['anomalous_flows_observed'] = 0
            self.detection_stats['suspicious_flows_classified'] = 0
            self.detection_stats['confirmed_attacks'] = 0

            for key in self.detection_stats['attack_classifications']:
                self.detection_stats['attack_classifications'][key] = 0
            for key in self.detection_stats['confidence_distribution']:
                self.detection_stats['confidence_distribution'][key] = 0

            self.detection_stats['avg_classification_confidence_attacks'] = 0.0
            self._attack_conf_sum = 0.0
            self._attack_conf_count = 0

            self.current_metrics['alerts_generated'] = 0
            self.current_metrics['confirmed_attacks'] = 0
            self.current_metrics['anomalous_flows_observed'] = 0
            self.current_metrics['flows_processed'] = 0

            try:
                self.review_flows.clear()
            except Exception:
                pass
