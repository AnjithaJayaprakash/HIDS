"""HTTP client for talking to the local host-agent (ids_runtime API)."""

from __future__ import annotations

from typing import Any, Dict, Optional

import requests


class HostAgentClient:
    def __init__(self, base_url: str):
        self.base_url = base_url.rstrip('/')

    def _get(self, path: str, params: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        url = f"{self.base_url}{path}"
        resp = requests.get(url, params=params, timeout=3)
        resp.raise_for_status()
        return resp.json()

    def get_metrics(self) -> Dict[str, Any]:
        return self._get('/api/metrics')

    def get_metrics_history(self, count: int = 120) -> Dict[str, Any]:
        return self._get('/api/metrics/history', params={'count': int(count)})

    def get_packets(self, limit: int = 50, resolve_dns: bool = True) -> Dict[str, Any]:
        return self._get(
            '/api/packets',
            params={'limit': int(limit), 'resolve_dns': 1 if resolve_dns else 0},
        )

    def get_status(self) -> Dict[str, Any]:
        return self._get('/api/status')

    def get_flows(self, limit: int = 25, resolve_dns: bool = True) -> Dict[str, Any]:
        return self._get(
            '/api/flows',
            params={'limit': int(limit), 'resolve_dns': 1 if resolve_dns else 0},
        )

    def get_alerts(self, count: int = 20) -> Dict[str, Any]:
        return self._get('/api/alerts', params={'count': int(count)})

    def get_shap_summary(self) -> Dict[str, Any]:
        return self._get('/api/explainability/shap_summary')
