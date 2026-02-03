"""Best-effort event sync from device -> admin server.

Design goals:
- Never block the realtime detection loop
- Retry transient errors with backoff
- Mark locally-stored events as sent when the server accepts them
"""

from __future__ import annotations

import queue
import threading
import time
from typing import Optional

import requests

from .event_store import LocalEventStore, StoredEvent


class EventSyncer:
    def __init__(
        self,
        *,
        store: LocalEventStore,
        server_url: str,
        enabled: bool = True,
        max_queue: int = 5000,
    ):
        self.store = store
        self.server_url = server_url.rstrip('/')
        self.enabled = enabled
        self._q: "queue.Queue[int]" = queue.Queue(maxsize=max_queue)
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None

    def start(self) -> None:
        if not self.enabled:
            return
        if self._thread and self._thread.is_alive():
            return
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=3)

    def enqueue_event_id(self, event_id: int) -> None:
        if not self.enabled:
            return
        try:
            self._q.put_nowait(int(event_id))
        except queue.Full:
            # Best-effort: if the sync queue is full, we still have the event
            # persisted locally as pending.
            return

    def _post_event(self, event: StoredEvent) -> bool:
        try:
            payload = {
                'device_id': event.device_id,
                'event_type': event.event_type,
                'flow_id': event.flow_id,
                'timestamp': event.timestamp,
                'payload': event.payload,
            }
            resp = requests.post(self.server_url, json=payload, timeout=5)
            return 200 <= resp.status_code < 300
        except Exception:
            return False

    def _run(self) -> None:
        # Retry loop with exponential backoff for failures.
        backoff = 1.0
        max_backoff = 30.0

        while not self._stop.is_set():
            try:
                event_id = self._q.get(timeout=0.5)
            except queue.Empty:
                continue

            # Load event from local pending list (cheap approach).
            # If it's no longer pending, skip.
            pending = {e.id: e for e in self.store.get_pending(limit=500)}
            event = pending.get(int(event_id))
            if not event:
                continue

            ok = self._post_event(event)
            if ok:
                self.store.mark_status(event.id, 'sent')
                backoff = 1.0
            else:
                # Requeue with backoff
                time.sleep(backoff)
                backoff = min(max_backoff, backoff * 2.0)
                self.enqueue_event_id(event.id)
