"""Local event storage for the user device.

Stores suspicious events/alerts locally in SQLite so the desktop runtime keeps
history even when the admin server is offline.
"""

from __future__ import annotations

import json
import sqlite3
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional


@dataclass(frozen=True)
class StoredEvent:
    id: int
    event_type: str
    device_id: str
    flow_id: str
    timestamp: float
    status: str
    payload: Dict[str, Any]


class LocalEventStore:
    def __init__(self, db_path: Path):
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self._conn.execute('PRAGMA journal_mode=WAL;')
        self._conn.execute('PRAGMA synchronous=NORMAL;')
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock:
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_type TEXT NOT NULL,
                    device_id TEXT NOT NULL,
                    flow_id TEXT NOT NULL,
                    ts REAL NOT NULL,
                    status TEXT NOT NULL DEFAULT 'pending',
                    payload_json TEXT NOT NULL,
                    created_at REAL NOT NULL
                );
                """
            )
            self._conn.execute('CREATE INDEX IF NOT EXISTS idx_events_status_ts ON events(status, ts DESC);')
            self._conn.execute('CREATE INDEX IF NOT EXISTS idx_events_flow ON events(flow_id);')
            self._conn.commit()

    def add_event(
        self,
        *,
        event_type: str,
        device_id: str,
        flow_id: str,
        timestamp: float,
        payload: Dict[str, Any],
        status: str = 'pending',
    ) -> int:
        now = time.time()
        payload_json = json.dumps(payload, ensure_ascii=False)
        with self._lock:
            cur = self._conn.execute(
                'INSERT INTO events(event_type, device_id, flow_id, ts, status, payload_json, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)',
                (event_type, device_id, flow_id, float(timestamp), status, payload_json, float(now)),
            )
            self._conn.commit()
            return int(cur.lastrowid)

    def mark_status(self, event_id: int, status: str) -> None:
        with self._lock:
            self._conn.execute('UPDATE events SET status=? WHERE id=?', (status, int(event_id)))
            self._conn.commit()

    def get_pending(self, limit: int = 200) -> List[StoredEvent]:
        lim = max(1, min(int(limit), 2000))
        with self._lock:
            cur = self._conn.execute(
                'SELECT id, event_type, device_id, flow_id, ts, status, payload_json FROM events WHERE status=? ORDER BY ts DESC LIMIT ?',
                ('pending', lim),
            )
            rows = cur.fetchall()
        out: List[StoredEvent] = []
        for (event_id, event_type, device_id, flow_id, ts, status, payload_json) in rows:
            try:
                payload = json.loads(payload_json) if payload_json else {}
            except Exception:
                payload = {}
            out.append(
                StoredEvent(
                    id=int(event_id),
                    event_type=str(event_type),
                    device_id=str(device_id),
                    flow_id=str(flow_id),
                    timestamp=float(ts),
                    status=str(status),
                    payload=payload,
                )
            )
        return out

    def list_events(self, status: Optional[str] = None, limit: int = 200) -> List[StoredEvent]:
        lim = max(1, min(int(limit), 2000))
        with self._lock:
            if status:
                cur = self._conn.execute(
                    'SELECT id, event_type, device_id, flow_id, ts, status, payload_json FROM events WHERE status=? ORDER BY ts DESC LIMIT ?',
                    (str(status), lim),
                )
            else:
                cur = self._conn.execute(
                    'SELECT id, event_type, device_id, flow_id, ts, status, payload_json FROM events ORDER BY ts DESC LIMIT ?',
                    (lim,),
                )
            rows = cur.fetchall()

        out: List[StoredEvent] = []
        for (event_id, event_type, device_id, flow_id, ts, status_val, payload_json) in rows:
            try:
                payload = json.loads(payload_json) if payload_json else {}
            except Exception:
                payload = {}
            out.append(
                StoredEvent(
                    id=int(event_id),
                    event_type=str(event_type),
                    device_id=str(device_id),
                    flow_id=str(flow_id),
                    timestamp=float(ts),
                    status=str(status_val),
                    payload=payload,
                )
            )
        return out

    def get_event(self, event_id: int) -> Optional[StoredEvent]:
        with self._lock:
            cur = self._conn.execute(
                'SELECT id, event_type, device_id, flow_id, ts, status, payload_json FROM events WHERE id=?',
                (int(event_id),),
            )
            row = cur.fetchone()
        if not row:
            return None
        (eid, event_type, device_id, flow_id, ts, status_val, payload_json) = row
        try:
            payload = json.loads(payload_json) if payload_json else {}
        except Exception:
            payload = {}
        return StoredEvent(
            id=int(eid),
            event_type=str(event_type),
            device_id=str(device_id),
            flow_id=str(flow_id),
            timestamp=float(ts),
            status=str(status_val),
            payload=payload,
        )

    def close(self) -> None:
        with self._lock:
            try:
                self._conn.close()
            except Exception:
                pass
