"""Realtime JSON endpoints for dashboard polling.

These endpoints proxy the host-agent runtime API so the browser can poll the
web_admin server (same-origin) without CORS issues.
"""

from __future__ import annotations

import logging

from flask import Blueprint, current_app, jsonify, request

from ..client import HostAgentClient


bp = Blueprint('realtime', __name__, url_prefix='/api/realtime')
logger = logging.getLogger(__name__)


@bp.route('/snapshot', methods=['GET'])
def snapshot():
    """Get a consolidated snapshot for real-time dashboard updates."""
    client = HostAgentClient(current_app.config.get('HOST_AGENT_URL'))

    history_count = request.args.get('history', 60, type=int)
    flows_limit = request.args.get('flows', 25, type=int)
    alerts_limit = request.args.get('alerts', 10, type=int)

    # Keep bounds sane to avoid accidental heavy polling
    history_count = max(0, min(int(history_count), 600))
    flows_limit = max(0, min(int(flows_limit), 100))
    alerts_limit = max(0, min(int(alerts_limit), 50))

    status = client.get_status()
    metrics = client.get_metrics()
    statistics = client.get_statistics()
    flows_payload = client.get_flows(limit=flows_limit, resolve_dns=True)
    shap_summary = client.get_shap_summary(minutes=10, top_k=8)
    review_payload = client.get_review_flows(limit=25)
    alerts_payload = client.get_alerts(count=alerts_limit) if alerts_limit else {}
    metrics_history = client.get_metrics_history(count=history_count) if history_count else []

    # Treat SHAP + review queues as optional so the dashboard never "goes blind"
    # when explainability isn't available (e.g., no confirmed alerts yet).
    errors = {}
    critical = {}
    for name, payload in (
        ('status', status),
        ('metrics', metrics),
        ('statistics', statistics),
        ('flows', flows_payload),
    ):
        if isinstance(payload, dict) and payload.get('error'):
            critical[name] = payload.get('error')

    for name, payload in (
        ('shap_summary', shap_summary),
        ('review_flows', review_payload),
    ):
        if isinstance(payload, dict) and payload.get('error'):
            errors[name] = payload.get('error')

    if critical:
        return jsonify({'error': 'Host agent unavailable', 'details': critical}), 503

    flows = []
    if isinstance(flows_payload, dict):
        flows = flows_payload.get('flows', []) or []

    review_flows = []
    if isinstance(review_payload, dict):
        review_flows = review_payload.get('items', []) or []

    if isinstance(shap_summary, dict) and shap_summary.get('error'):
        shap_summary = {'minutes': 10, 'alerts_considered': 0, 'top_features': []}

    if isinstance(review_payload, dict) and review_payload.get('error'):
        review_flows = []

    # Extract alerts list
    recent_alerts = []
    if isinstance(alerts_payload, dict) and not alerts_payload.get('error'):
        recent_alerts = alerts_payload.get('alerts', []) or []

    payload = {
        'status': status,
        'metrics': metrics,
        'statistics': statistics,
        'flows': flows,
        'metrics_history': metrics_history,
        'shap_summary': shap_summary,
        'review_flows': review_flows,
        'recent_alerts': recent_alerts,
    }
    if errors:
        payload['partial_errors'] = errors
    return jsonify(payload)


@bp.route('/packets', methods=['GET'])
def packets():
    """Proxy recent packet samples from the host agent.

    The browser polls the web_admin server (same-origin) and this endpoint
    forwards the request to the host agent to avoid CORS complexity.
    """
    client = HostAgentClient(current_app.config.get('HOST_AGENT_URL'))

    limit = request.args.get('limit', 100, type=int)
    limit = max(1, min(int(limit), 1000))

    resolve_dns = request.args.get('resolve_dns', 1, type=int) == 1

    payload = client.get_packets(limit=limit, resolve_dns=resolve_dns)
    if isinstance(payload, dict) and payload.get('error'):
        return jsonify({'error': 'Host agent unavailable', 'details': payload.get('error')}), 503
    return jsonify(payload)
