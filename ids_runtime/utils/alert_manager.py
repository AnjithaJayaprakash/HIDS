"""
Alert Management System
Handles alert queuing, storage, filtering, and feedback tracking
"""
import json
import logging
import os
import threading
from collections import deque
from datetime import datetime, timedelta, timezone
from typing import Dict, List, Optional, Any
from uuid import uuid4
from pathlib import Path

# Indian Standard Time (IST = UTC+5:30)
IST = timezone(timedelta(hours=5, minutes=30))

# Try to import database module for Supabase sync
try:
    from database.connection import get_connection, init_db, test_connection
    SUPABASE_AVAILABLE = True
except ImportError:
    SUPABASE_AVAILABLE = False


def _sync_alert_to_supabase(alert_data: Dict) -> bool:
    """Sync an alert to Supabase PostgreSQL database.
    
    Returns True if successful, False otherwise.
    """
    if not SUPABASE_AVAILABLE:
        return False
    
    try:
        conn = get_connection()
        cursor = conn.cursor()
        
        # Extract data from alert
        flow = alert_data.get('flow', {})
        detection = alert_data.get('detection', {})
        
        attack_type = detection.get('attack_type', detection.get('attack_type_raw', 'Unknown'))
        severity = detection.get('taxonomy_level', 'Confirmed Attack')
        confidence = detection.get('classifier_confidence', detection.get('confidence', 0.0))
        
        # Insert into alerts table
        cursor.execute("""
            INSERT INTO alerts (
                attack_type, severity, confidence,
                source_ip, dest_ip, source_port, dest_port, protocol, flow_data
            )
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
            RETURNING id
        """, (
            attack_type,
            severity,
            float(confidence) if confidence else 0.0,
            flow.get('src_ip'),
            flow.get('dst_ip'),
            flow.get('src_port'),
            flow.get('dst_port'),
            str(flow.get('protocol', '')),
            json.dumps(alert_data)
        ))
        
        result = cursor.fetchone()
        conn.commit()
        logging.getLogger(__name__).info(f"Alert synced to Supabase: ID {result[0]}")
        return True
        
    except Exception as e:
        logging.getLogger(__name__).warning(f"Failed to sync alert to Supabase: {e}")
        return False


def _json_safe(value: Any) -> Any:
    """Convert common ML/runtime objects into JSON-serializable Python types."""
    if value is None or isinstance(value, (str, int, float, bool)):
        return value

    # datetime-like
    if isinstance(value, datetime):
        return value.isoformat()

    # dict-like
    if isinstance(value, dict):
        return {str(k): _json_safe(v) for k, v in value.items()}

    # list/tuple/set
    if isinstance(value, (list, tuple, set)):
        return [_json_safe(v) for v in value]

    # pathlib
    if isinstance(value, Path):
        return str(value)

    # numpy scalar / array (avoid importing numpy as a hard dependency)
    tolist = getattr(value, 'tolist', None)
    if callable(tolist):
        try:
            return _json_safe(tolist())
        except Exception:
            pass

    item = getattr(value, 'item', None)
    if callable(item):
        try:
            return _json_safe(item())
        except Exception:
            pass

    # fallback: stringify
    return str(value)


class Alert:
    """Represents a single intrusion detection alert"""
    
    def __init__(self, flow_id: str, flow_data: Dict, detection_result: Dict,
                 explanation: Dict, timestamp: Optional[datetime] = None):
        """
        Initialize alert
        
        Args:
            flow_id: Unique flow identifier
            flow_data: Flow metadata (src_ip, dst_ip, ports, protocol)
            detection_result: Detection results (anomaly, attack_type, confidence)
            explanation: SHAP-based explanation
            timestamp: Alert timestamp (default: now)
        """
        self.id = str(uuid4())
        self.timestamp = timestamp or datetime.now(IST)
        self.flow_id = flow_id
        self.flow = flow_data
        self.detection = detection_result
        self.explanation = explanation
        self.feedback = {
            'user_verdict': None,  # 'TP', 'FP', None
            'timestamp': None,
            'comment': None
        }
        self.dismissed = False
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert alert to dictionary (JSON-serializable)"""
        return {
            'id': self.id,
            'timestamp': self.timestamp.isoformat(),
            'flow_id': self.flow_id,
            'flow': _json_safe(self.flow),
            'detection': _json_safe(self.detection),
            'explanation': _json_safe(self.explanation),
            'feedback': _json_safe(self.feedback),
            'dismissed': self.dismissed
        }
    
    def mark_feedback(self, verdict: str, comment: str = None):
        """Mark alert with user feedback"""
        if verdict not in ['TP', 'FP']:
            raise ValueError(f"Invalid verdict: {verdict}. Must be 'TP' or 'FP'")
        self.feedback['user_verdict'] = verdict
        self.feedback['timestamp'] = datetime.now(IST).isoformat()
        self.feedback['comment'] = comment


class AlertManager:
    """Manages alert queue, storage, and retrieval"""
    
    def __init__(self, max_alerts: int = 1000, persistence_dir: Optional[Path] = None):
        """
        Initialize alert manager
        
        Args:
            max_alerts: Maximum alerts to keep in memory
            persistence_dir: Directory for persistent storage of alerts
        """
        self.alerts = deque(maxlen=max_alerts)
        self.alerts_by_id = {}
        self.persistence_dir = Path(persistence_dir) if persistence_dir else None
        self.max_alerts = max_alerts
        self.logger = logging.getLogger(__name__)
        
        # Statistics
        self.stats = {
            'total_alerts': 0,
            # Alerts are ONLY created for confirmed classifier ATTACK decisions.
            'confirmed_attacks_detected': 0,
            'critical_attacks_detected': 0,
            'pending_review': 0,
            'avg_classification_confidence_attacks': 0.0,
            'by_attack_type': {},
            'by_taxonomy': {
                'Normal': 0,
                'Unusual': 0,
                'Suspicious': 0,
                'Confirmed Attack': 0,
                'Critical Attack': 0,
            },
        }

        # Rolling confidence accumulator for average classification confidence (attacks only)
        self._confidence_sum = 0.0
        self._confidence_count = 0
        
        # Thread safety
        self.lock = threading.RLock()
        
        # Create persistence directory if needed
        if self.persistence_dir:
            self.persistence_dir.mkdir(parents=True, exist_ok=True)
        
        self.logger.info(f"AlertManager initialized (max {max_alerts} alerts)")
    
    def add_alert(self, alert: Alert) -> str:
        """
        Add alert to manager
        
        Args:
            alert: Alert object to add
        
        Returns:
            Alert ID
        """
        with self.lock:
            self.alerts.append(alert)
            self.alerts_by_id[alert.id] = alert
            
            # Update statistics
            self.stats['total_alerts'] += 1
            det = getattr(alert, 'detection', {}) or {}

            taxonomy = str(det.get('taxonomy_level') or 'Confirmed Attack')
            if taxonomy in self.stats['by_taxonomy']:
                self.stats['by_taxonomy'][taxonomy] += 1

            # Confirmed/Critical counts are taxonomy-based (prevents benign+high anomaly false urgency)
            if taxonomy == 'Confirmed Attack':
                self.stats['confirmed_attacks_detected'] += 1
            elif taxonomy == 'Critical Attack':
                self.stats['critical_attacks_detected'] += 1

            # Average classification confidence (attacks only)
            conf = det.get('classifier_confidence', det.get('confidence', 0.0))
            try:
                conf_f = float(conf)
            except Exception:
                conf_f = 0.0

            self._confidence_sum += conf_f
            self._confidence_count += 1
            self.stats['avg_classification_confidence_attacks'] = (
                self._confidence_sum / max(self._confidence_count, 1)
            )
            
            # Track by (display) attack classification
            attack_type = det.get('attack_type', det.get('attack_type_raw', 'Other'))
            self.stats['by_attack_type'][attack_type] = \
                self.stats['by_attack_type'].get(attack_type, 0) + 1

            # Pending review = alerts without feedback
            try:
                self.stats['pending_review'] = len([a for a in self.alerts if (a.feedback or {}).get('user_verdict') is None])
            except Exception:
                pass
            
            # Persist to disk if configured
            if self.persistence_dir:
                self._persist_alert(alert)
            
            # Sync to Supabase (non-blocking)
            try:
                alert_dict = alert.to_dict()
                threading.Thread(
                    target=_sync_alert_to_supabase, 
                    args=(alert_dict,),
                    daemon=True
                ).start()
            except Exception as e:
                self.logger.warning(f"Supabase sync thread failed: {e}")
            
            self.logger.debug(f"Alert added: {alert.id} ({alert.detection.get('attack_type', 'UNKNOWN')})")
            return alert.id
    
    def get_alert(self, alert_id: str) -> Optional[Alert]:
        """Get alert by ID"""
        with self.lock:
            return self.alerts_by_id.get(alert_id)
    
    def get_recent_alerts(self, count: int = 50, offset: int = 0,
                         filter_attack_type: Optional[str] = None) -> List[Dict]:
        """
        Get recent alerts with optional filtering
        
        Args:
            count: Number of alerts to return
            offset: Offset for pagination
            filter_attack_type: Filter by attack type
        
        Returns:
            List of alert dictionaries
        """
        with self.lock:
            # Convert to list and reverse for most recent first
            alerts_list = list(reversed(self.alerts))
            
            # Apply filter
            if filter_attack_type:
                alerts_list = [a for a in alerts_list
                              if a.detection.get('attack_type') == filter_attack_type]
            
            # Apply pagination
            alerts_list = alerts_list[offset:offset + count]
            
            return [alert.to_dict() for alert in alerts_list]
    
    def get_alerts_in_timerange(self, start_time: datetime, end_time: datetime) -> List[Dict]:
        """Get alerts within a time range"""
        with self.lock:
            filtered = [a for a in self.alerts
                       if start_time <= a.timestamp <= end_time]
            return [alert.to_dict() for alert in filtered]
    
    def get_critical_alerts(self, confidence_threshold: float = 0.8) -> List[Dict]:
        """Get high-urgency alerts (Confirmed/Critical) based on taxonomy and confidence."""
        with self.lock:
            try:
                filtered: List[Alert] = []
                for a in self.alerts:
                    det = getattr(a, 'detection', {}) or {}
                    conf = det.get('classifier_confidence', det.get('confidence', 0.0))
                    taxonomy = det.get('taxonomy_level', '')
                    if taxonomy in ('Confirmed Attack', 'Critical Attack') and float(conf) >= confidence_threshold:
                        filtered.append(a)
                return [alert.to_dict() for alert in reversed(filtered)]
            except Exception as e:
                self.logger.error(f"Error filtering critical alerts: {e}")
                return []

    def get_shap_summary(self, minutes: int = 10, top_k: int = 8) -> Dict[str, Any]:
        """Aggregate top SHAP features over the last N minutes.

        Uses the per-alert explanation payload (top_features). Since only top_k
        features are stored per alert, this produces an approximate global view.
        """
        minutes = max(1, int(minutes))
        top_k = max(1, int(top_k))

        cutoff = datetime.now(IST) - timedelta(minutes=minutes)

        totals: Dict[str, float] = {}
        counts: Dict[str, int] = {}
        alerts_considered = 0

        with self.lock:
            for a in self.alerts:
                if a.timestamp < cutoff:
                    continue
                exp = getattr(a, 'explanation', {}) or {}
                feats = exp.get('top_features') if isinstance(exp, dict) else None
                if not feats:
                    continue
                alerts_considered += 1
                for feat in feats:
                    if not isinstance(feat, dict):
                        continue
                    name = str(feat.get('name') or '').strip()
                    if not name:
                        continue
                    try:
                        shap_val = float(feat.get('shap_value', 0.0))
                    except Exception:
                        shap_val = 0.0
                    totals[name] = totals.get(name, 0.0) + abs(shap_val)
                    counts[name] = counts.get(name, 0) + 1

        items = []
        for name, total_abs in totals.items():
            c = counts.get(name, 1)
            items.append({
                'name': name,
                'mean_abs_shap': total_abs / max(c, 1),
                'total_abs_shap': total_abs,
                'occurrences': c,
            })
        items.sort(key=lambda x: x['mean_abs_shap'], reverse=True)

        return {
            'minutes': minutes,
            'alerts_considered': alerts_considered,
            'top_features': items[:top_k],
        }
    
    def mark_alert_feedback(self, alert_id: str, verdict: str, comment: str = None):
        """Mark alert with feedback"""
        with self.lock:
            alert = self.alerts_by_id.get(alert_id)
            if alert:
                try:
                    alert.mark_feedback(verdict, comment)
                    self.logger.info(f"Feedback recorded for alert {alert_id}: {verdict}")
                    return True
                except ValueError as e:
                    self.logger.error(f"Invalid feedback: {e}")
                    return False
        return False
    
    def dismiss_alert(self, alert_id: str):
        """Dismiss an alert"""
        with self.lock:
            alert = self.alerts_by_id.get(alert_id)
            if alert:
                alert.dismissed = True
                self.logger.debug(f"Alert dismissed: {alert_id}")
    
    def get_statistics(self) -> Dict[str, Any]:
        """Get alert statistics"""
        with self.lock:
            # Keep pending_review fresh
            try:
                self.stats['pending_review'] = len([a for a in self.alerts if (a.feedback or {}).get('user_verdict') is None])
            except Exception:
                self.stats['pending_review'] = self.stats.get('pending_review', 0)
            return dict(self.stats)
    
    def clear_old_alerts(self, days: int = 7):
        """Remove alerts older than specified days"""
        with self.lock:
            cutoff = datetime.now(IST) - timedelta(days=days)
            alerts_to_remove = [a.id for a in self.alerts if a.timestamp < cutoff]
            
            for alert_id in alerts_to_remove:
                if alert_id in self.alerts_by_id:
                    del self.alerts_by_id[alert_id]
            
            self.logger.info(f"Removed {len(alerts_to_remove)} alerts older than {days} days")
    
    def _persist_alert(self, alert: Alert):
        """Persist alert to disk"""
        if not self.persistence_dir:
            return
        
        try:
            # Use timestamp for organizing files
            date_dir = self.persistence_dir / alert.timestamp.strftime('%Y-%m-%d')
            date_dir.mkdir(exist_ok=True)
            
            # Write alert as JSON
            alert_file = date_dir / f"{alert.id}.json"
            with open(alert_file, 'w') as f:
                json.dump(alert.to_dict(), f, indent=2, default=str)
        except Exception as e:
            self.logger.error(f"Failed to persist alert: {e}")
    
    def load_persisted_alerts(self, days: int = 1):
        """Load alerts from disk"""
        if not self.persistence_dir:
            return
        
        try:
            cutoff = datetime.now(IST) - timedelta(days=days)
            loaded_count = 0

            for alert_file in self.persistence_dir.rglob('*.json'):
                try:
                    with open(alert_file, 'r') as f:
                        alert_dict = json.load(f)
                    
                    # Reconstruct alert
                    timestamp = datetime.fromisoformat(alert_dict['timestamp'])
                    if timestamp > cutoff:
                        alert = Alert(
                            flow_id=alert_dict['flow_id'],
                            flow_data=alert_dict['flow'],
                            detection_result=alert_dict['detection'],
                            explanation=alert_dict['explanation'],
                            timestamp=timestamp
                        )
                        alert.id = alert_dict['id']  # Preserve original ID
                        alert.feedback = alert_dict.get('feedback', {})
                        alert.dismissed = alert_dict.get('dismissed', False)
                        
                        self.alerts.append(alert)
                        self.alerts_by_id[alert.id] = alert
                        loaded_count += 1
                except Exception as e:
                    self.logger.warning(f"Failed to load alert from {alert_file}: {e}")
            
            self.logger.info(f"Loaded {loaded_count} persisted alerts")
        except Exception as e:
            self.logger.error(f"Failed to load persisted alerts: {e}")


class AlertFilter:
    """Helper class for filtering alerts"""
    
    @staticmethod
    def by_severity(alerts: List[Alert], severity: str) -> List[Alert]:
        """Filter alerts by severity"""
        if severity == 'high':
            return [a for a in alerts if (a.detection.get('classifier_confidence', a.detection.get('confidence', 0)) or 0) > 0.8]
        elif severity == 'medium':
            c = lambda a: (a.detection.get('classifier_confidence', a.detection.get('confidence', 0)) or 0)
            return [a for a in alerts if 0.5 < c(a) <= 0.8]
        elif severity == 'low':
            return [a for a in alerts if (a.detection.get('classifier_confidence', a.detection.get('confidence', 0)) or 0) <= 0.5]
        return alerts
    
    @staticmethod
    def by_attack_type(alerts: List[Alert], attack_type: str) -> List[Alert]:
        """Filter alerts by attack type"""
        return [a for a in alerts if a.detection.get('attack_type') == attack_type]
    
    @staticmethod
    def by_source_ip(alerts: List[Alert], source_ip: str) -> List[Alert]:
        """Filter alerts by source IP"""
        return [a for a in alerts if a.flow.get('src_ip') == source_ip]
    
    @staticmethod
    def by_destination_port(alerts: List[Alert], port: int) -> List[Alert]:
        """Filter alerts by destination port"""
        return [a for a in alerts if a.flow.get('dst_port') == port]
    
    @staticmethod
    def unfeedback(alerts: List[Alert]) -> List[Alert]:
        """Get alerts without feedback"""
        return [a for a in alerts if a.feedback.get('user_verdict') is None]
