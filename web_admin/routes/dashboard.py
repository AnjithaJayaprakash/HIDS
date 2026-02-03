"""
Dashboard routes
"""
from flask import Blueprint, render_template, current_app
from ..client import HostAgentClient
import logging
import time
import requests


bp = Blueprint('dashboard', __name__, url_prefix='/')
logger = logging.getLogger(__name__)


@bp.route('/dashboard')
def dashboard():
    """Main dashboard"""
    try:
        base_url = str(current_app.config.get('HOST_AGENT_URL') or 'http://127.0.0.1:5001')
        client = HostAgentClient(base_url)

        # Ultra-fast agent probe: keep the page responsive even during model warm-up.
        agent_available = False
        try:
            r = requests.get(f"{base_url}/health", timeout=0.6)
            agent_available = (r.status_code == 200)
        except Exception:
            agent_available = False

        if not agent_available:
            return render_template(
                'dashboard_modern.html',
                agent_available=False,
                status=None,
                metrics=None,
                statistics=None,
            )

        # IMPORTANT: keep the server-side render fast and resilient.
        # This page hydrates via JS polling to /api/realtime/snapshot after load.
        # Avoid doing multiple blocking requests here.
        status = {
            'status': 'running',
            'interface': '—',
            'flows_active': 0,
            'timestamp': None,
        }
        
        return render_template('dashboard_modern.html',
                             agent_available=True,
                             status=status,
                             metrics={},
                             statistics={},
                             recent_alerts=[],
                             shap_summary={'minutes': 10, 'alerts_considered': 0, 'top_features': []},
                             active_flows=[],
                             review_flows=[])
    except Exception as e:
        logger.error(f"Error in dashboard: {e}")
        return render_template('dashboard_modern.html', 
                             agent_available=False,
                             error=str(e))
