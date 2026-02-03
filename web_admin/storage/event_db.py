"""Server-side event database for the admin panel.

Uses SQLite for a lightweight prototype deployment.
"""

from __future__ import annotations

import json
import logging
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Optional


logger = logging.getLogger(__name__)


class AdminEventDB:
    def __init__(self, db_path: Path):
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self._conn.execute('PRAGMA journal_mode=WAL;')
        self._conn.execute('PRAGMA synchronous=NORMAL;')
        self._init_schema()
        logger.info('AdminEventDB initialized at %s', self.db_path)

    def suppress_pending_benign_reviews(self) -> int:
        """One-time cleanup: auto-reject any pending BENIGN needs_review rows.

        This covers the common case where older clients accidentally emitted
        needs_review events that were already classified as BENIGN.
        """
        now = time.time()
        with self._lock:
            cur = self._conn.execute(
                """
                UPDATE events
                SET status='rejected',
                    admin_comment=COALESCE(admin_comment, 'Auto-suppressed: BENIGN must never be reviewed.'),
                    decided_at=COALESCE(decided_at, ?)
                WHERE status='pending'
                  AND LOWER(event_type)='needs_review'
                  AND UPPER(TRIM(COALESCE(anomaly_class, ''))) IN ('BENIGN', 'NORMAL')
                """,
                (float(now),),
            )
            self._conn.commit()
            return int(cur.rowcount or 0)

    def _init_schema(self) -> None:
        with self._lock:
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    device_id TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    flow_id TEXT NOT NULL,
                    ts REAL NOT NULL,
                    anomaly_class TEXT,
                    confidence REAL,
                    src_ip TEXT,
                    dst_ip TEXT,
                    dst_domain TEXT,
                    status TEXT NOT NULL DEFAULT 'pending',
                    admin_comment TEXT,
                    payload_json TEXT NOT NULL,
                    shap_json TEXT,
                    created_at REAL NOT NULL,
                    decided_at REAL
                );
                """
            )
            self._conn.execute('CREATE INDEX IF NOT EXISTS idx_events_status_ts ON events(status, ts DESC);')
            self._conn.execute('CREATE INDEX IF NOT EXISTS idx_events_device_ts ON events(device_id, ts DESC);')
            self._conn.commit()

    def insert_event(self, event: Dict[str, Any]) -> int:
        now = time.time()
        device_id = str(event.get('device_id') or 'unknown')
        event_type = str(event.get('event_type') or 'unknown')
        flow_id = str(event.get('flow_id') or '')
        ts = float(event.get('timestamp') or now)

        payload = event.get('payload') if isinstance(event.get('payload'), dict) else {}
        detection = payload.get('detection') if isinstance(payload.get('detection'), dict) else {}
        flow = payload.get('flow') if isinstance(payload.get('flow'), dict) else {}

        def _norm(val: Any) -> str:
            try:
                return str(val).strip().upper()
            except Exception:
                return ''

        det_verdict = _norm(
            detection.get('verdict')
            or detection.get('classifier_verdict')
            or detection.get('decision')
            or detection.get('label')
        )
        det_attack_type = detection.get('attack_type_raw') or detection.get('attack_type')
        det_traffic_state = detection.get('traffic_state')

        anomaly_class = det_attack_type or det_traffic_state or (det_verdict or None) or event_type
        confidence = detection.get('classifier_confidence') or detection.get('confidence')

        src_ip = flow.get('src_ip')
        dst_ip = flow.get('dst_ip')
        dst_domain = flow.get('dst_domain') or detection.get('dst_domain')

        # Policy: classifier-BENIGN must never show up as a review item.
        # If an older client sends needs_review with BENIGN classification/verdict, auto-suppress.
        status = 'pending'
        admin_comment = None
        try:
            anomaly_norm = _norm(anomaly_class)
            traffic_norm = _norm(det_traffic_state)
            is_benign = (
                det_verdict == 'BENIGN'
                or anomaly_norm in ('BENIGN', 'NORMAL')
                or anomaly_norm.startswith('BENIGN')
                or traffic_norm in ('BENIGN', 'NORMAL')
                or traffic_norm.startswith('BENIGN')
            )

            if str(event_type).lower() == 'needs_review' and is_benign:
                status = 'rejected'
                admin_comment = 'Auto-suppressed: BENIGN must never be reviewed.'
        except Exception:
            status = 'pending'
            admin_comment = None

        payload_json = json.dumps(event, ensure_ascii=False)

        with self._lock:
            cur = self._conn.execute(
                """
                INSERT INTO events(
                    device_id, event_type, flow_id, ts,
                    anomaly_class, confidence, src_ip, dst_ip, dst_domain,
                    status, admin_comment, payload_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    device_id,
                    event_type,
                    flow_id,
                    ts,
                    str(anomaly_class) if anomaly_class is not None else None,
                    float(confidence) if confidence is not None else None,
                    str(src_ip) if src_ip is not None else None,
                    str(dst_ip) if dst_ip is not None else None,
                    str(dst_domain) if dst_domain is not None else None,
                    str(status),
                    (str(admin_comment) if admin_comment else None),
                    payload_json,
                    float(now),
                ),
            )
            self._conn.commit()
            return int(cur.lastrowid)

    def list_events(self, status: Optional[str] = None, limit: int = 100) -> List[Dict[str, Any]]:
        lim = max(1, min(int(limit), 1000))
        with self._lock:
            if status:
                cur = self._conn.execute(
                    'SELECT id, device_id, event_type, flow_id, ts, anomaly_class, confidence, src_ip, dst_ip, dst_domain, status, admin_comment, shap_json FROM events WHERE status=? ORDER BY ts DESC LIMIT ?',
                    (str(status), lim),
                )
            else:
                cur = self._conn.execute(
                    'SELECT id, device_id, event_type, flow_id, ts, anomaly_class, confidence, src_ip, dst_ip, dst_domain, status, admin_comment, shap_json FROM events ORDER BY ts DESC LIMIT ?',
                    (lim,),
                )
            rows = cur.fetchall()

        out: List[Dict[str, Any]] = []
        for r in rows:
            (event_id, device_id, event_type, flow_id, ts, anomaly_class, confidence, src_ip, dst_ip, dst_domain, status, admin_comment, shap_json) = r
            shap = None
            if shap_json:
                try:
                    shap = json.loads(shap_json)
                except Exception:
                    shap = None
            out.append(
                {
                    'id': int(event_id),
                    'device_id': device_id,
                    'event_type': event_type,
                    'flow_id': flow_id,
                    'timestamp': float(ts),
                    'anomaly_class': anomaly_class,
                    'confidence': confidence,
                    'src_ip': src_ip,
                    'dst_ip': dst_ip,
                    'dst_domain': dst_domain,
                    'status': status,
                    'admin_comment': admin_comment,
                    'shap': shap,
                }
            )
        return out

    def get_event_payload(self, event_id: int) -> Optional[Dict[str, Any]]:
        with self._lock:
            cur = self._conn.execute('SELECT payload_json FROM events WHERE id=?', (int(event_id),))
            row = cur.fetchone()
        if not row:
            return None
        try:
            return json.loads(row[0])
        except Exception:
            return None

    def get_event(self, event_id: int) -> Optional[Dict[str, Any]]:
        """Return a single event with decoded payload + shap (if present)."""
        with self._lock:
            cur = self._conn.execute(
                'SELECT id, device_id, event_type, flow_id, ts, anomaly_class, confidence, src_ip, dst_ip, dst_domain, status, admin_comment, payload_json, shap_json, created_at, decided_at FROM events WHERE id=?',
                (int(event_id),),
            )
            row = cur.fetchone()

        if not row:
            return None

        (
            _id,
            device_id,
            event_type,
            flow_id,
            ts,
            anomaly_class,
            confidence,
            src_ip,
            dst_ip,
            dst_domain,
            status,
            admin_comment,
            payload_json,
            shap_json,
            created_at,
            decided_at,
        ) = row

        payload = None
        try:
            payload = json.loads(payload_json) if payload_json else None
        except Exception:
            payload = None

        shap = None
        try:
            shap = json.loads(shap_json) if shap_json else None
        except Exception:
            shap = None

        return {
            'id': int(_id),
            'device_id': device_id,
            'event_type': event_type,
            'flow_id': flow_id,
            'timestamp': float(ts),
            'anomaly_class': anomaly_class,
            'confidence': confidence,
            'src_ip': src_ip,
            'dst_ip': dst_ip,
            'dst_domain': dst_domain,
            'status': status,
            'admin_comment': admin_comment,
            'payload': payload,
            'shap': shap,
            'created_at': float(created_at) if created_at is not None else None,
            'decided_at': float(decided_at) if decided_at is not None else None,
        }

    def set_decision(self, event_id: int, decision: str, comment: Optional[str] = None) -> None:
        now = time.time()
        with self._lock:
            self._conn.execute(
                'UPDATE events SET status=?, admin_comment=?, decided_at=? WHERE id=?',
                (str(decision), (str(comment) if comment else None), float(now), int(event_id)),
            )
            self._conn.commit()

    def set_shap(self, event_id: int, shap: Dict[str, Any]) -> None:
        shap_json = json.dumps(shap, ensure_ascii=False)
        with self._lock:
            self._conn.execute('UPDATE events SET shap_json=? WHERE id=?', (shap_json, int(event_id)))
            self._conn.commit()
