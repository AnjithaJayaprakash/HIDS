"""
Client for communicating with Host Agent API
"""
import logging
import requests
from typing import Dict, List, Any, Optional
from datetime import datetime


logger = logging.getLogger(__name__)


class HostAgentClient:
    """Client for Host Agent REST API"""
    
    def __init__(self, base_url: str = 'http://localhost:5001'):
        """
        Initialize client
        
        Args:
            base_url: Base URL of host agent API
        """
        self.base_url = base_url
        self.timeout = 5
    
    def _get(self, endpoint: str, params: Optional[Dict] = None) -> Dict[str, Any]:
        """Make GET request"""
        try:
            url = f"{self.base_url}{endpoint}"
            response = requests.get(url, params=params, timeout=self.timeout)
            response.raise_for_status()
            return response.json()
        except requests.exceptions.RequestException as e:
            logger.error(f"Error getting {endpoint}: {e}")
            return {'error': str(e)}
    
    def _post(self, endpoint: str, data: Optional[Dict] = None) -> Dict[str, Any]:
        """Make POST request"""
        try:
            url = f"{self.base_url}{endpoint}"
            response = requests.post(url, json=data, timeout=self.timeout)
            response.raise_for_status()
            return response.json()
        except requests.exceptions.RequestException as e:
            logger.error(f"Error posting {endpoint}: {e}")
            return {'error': str(e)}
    
    def get_status(self) -> Dict[str, Any]:
        """Get system status"""
        return self._get('/api/status')
    
    def get_metrics(self) -> Dict[str, Any]:
        """Get current metrics"""
        return self._get('/api/metrics')
    
    def get_metrics_history(self, count: int = 100) -> List[Dict]:
        """Get metrics history"""
        data = self._get('/api/metrics/history', {'count': count})
        return data.get('history', [])
    
    def get_statistics(self) -> Dict[str, Any]:
        """Get detection statistics"""
        return self._get('/api/statistics')
    
    def get_alerts(self, count: int = 50, offset: int = 0, 
                  attack_type: Optional[str] = None) -> Dict[str, Any]:
        """Get recent alerts"""
        params = {'count': count, 'offset': offset}
        if attack_type:
            params['attack_type'] = attack_type
        return self._get('/api/alerts', params)
    
    def get_alert(self, alert_id: str) -> Dict[str, Any]:
        """Get specific alert"""
        return self._get(f'/api/alerts/{alert_id}')
    
    def submit_feedback(self, alert_id: str, verdict: str, 
                       comment: Optional[str] = None) -> Dict[str, Any]:
        """Submit feedback for alert"""
        data = {'verdict': verdict}
        if comment:
            data['comment'] = comment
        return self._post(f'/api/alerts/{alert_id}/feedback', data)
    
    def dismiss_alert(self, alert_id: str) -> Dict[str, Any]:
        """Dismiss alert"""
        return self._post(f'/api/alerts/{alert_id}/dismiss')
    
    def get_critical_alerts(self, threshold: float = 0.8) -> Dict[str, Any]:
        """Get critical alerts"""
        return self._get('/api/alerts/critical', {'threshold': threshold})

    def get_shap_summary(self, minutes: int = 10, top_k: int = 8) -> Dict[str, Any]:
        """Get global SHAP summary for last N minutes."""
        return self._get('/api/explainability/shap_summary', {'minutes': minutes, 'top_k': top_k})
    
    def get_flows(self, limit: int = 25, resolve_dns: bool = True) -> Dict[str, Any]:
        """Get active flows.

        Args:
            limit: Maximum flows to return
            resolve_dns: If true, ask the agent to include cached domain names
                         (best-effort; may be null on first request)
        """
        params = {
            'limit': int(limit),
            'resolve_dns': 1 if resolve_dns else 0,
        }
        return self._get('/api/flows', params)

    def get_review_flows(self, limit: int = 50) -> Dict[str, Any]:
        """Get AE-only review queue items (Suspicious but not confirmed attack)."""
        return self._get('/api/review_flows', {'limit': int(limit)})

    def get_packets(self, limit: int = 100, resolve_dns: bool = True) -> Dict[str, Any]:
        """Get recent packet samples from the host agent.

        Args:
            limit: Maximum packets to return
            resolve_dns: If true, ask the agent to include cached domain names
                         (best-effort; may be null on first request)
        """
        return self._get(
            '/api/packets',
            {
                'limit': int(limit),
                'resolve_dns': 1 if resolve_dns else 0,
            },
        )
    
    def get_config(self) -> Dict[str, Any]:
        """Get configuration"""
        return self._get('/api/config')
    
    def update_config(self, config: Dict[str, Any]) -> Dict[str, Any]:
        """Update configuration"""
        return self._post('/api/config', config)
    
    def health_check(self) -> bool:
        """Check if agent is healthy"""
        try:
            response = requests.get(f"{self.base_url}/health", timeout=2)
            return response.status_code == 200
        except:
            return False
