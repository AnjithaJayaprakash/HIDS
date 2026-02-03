"""
Alert routes
"""
from flask import Blueprint, render_template, request, jsonify, current_app
from ..client import HostAgentClient
import logging
import json


bp = Blueprint('alerts', __name__, url_prefix='/alerts')
logger = logging.getLogger(__name__)


@bp.route('/')
def alerts_list():
    """Alert list page"""
    try:
        client = HostAgentClient(current_app.config.get('HOST_AGENT_URL'))
        
        # Get parameters
        page = request.args.get('page', 1, type=int)
        per_page = 20
        offset = (page - 1) * per_page
        attack_type = request.args.get('attack_type')
        
        # Get alerts
        data = client.get_alerts(count=per_page, offset=offset)
        alerts = data.get('alerts', [])
        total = data.get('total', 0)
        
        # Filter by attack type if provided
        if attack_type:
            alerts = [a for a in alerts if a.get('detection', {}).get('attack_type') == attack_type]
        
        has_next = (page * per_page) < total

        return render_template(
            'alerts.html',
            alerts=alerts,
            total_alerts=total,
            page=page,
            has_next=has_next,
            attack_type=attack_type,
        )
    except Exception as e:
        logger.error(f"Error in alerts_list: {e}")
        return render_template('alerts.html', error=str(e), alerts=[])


@bp.route('/<alert_id>')
def alert_detail(alert_id):
    """Alert detail page with explanation"""
    try:
        client = HostAgentClient(current_app.config.get('HOST_AGENT_URL'))
        
        alert = client.get_alert(alert_id)
        
        if 'error' in alert:
            return render_template('alert_detail.html', error='Alert not found'), 404
        
        # Format JSON for display (never fail the page render)
        alert_json = json.dumps(alert, indent=2, default=str)
        
        # Get explanation
        explanation = alert.get('explanation', {})
        if isinstance(explanation, str):
            explanation = {'summary': explanation}

        # Normalize explanation structure expected by the template
        if not isinstance(explanation, dict):
            explanation = {'summary': str(explanation)}
        explanation.setdefault('summary', '')
        explanation.setdefault('top_features', [])
        
        return render_template('alert_detail.html', 
                             alert=alert,
                             alert_json=alert_json,
                             explanation=explanation)
    except Exception as e:
        logger.error(f"Error in alert_detail: {e}")
        return render_template('alert_detail.html', error=str(e)), 500


@bp.route('/<alert_id>/feedback', methods=['POST'])
def submit_feedback(alert_id):
    """Submit feedback for alert"""
    try:
        label = request.form.get('label')  # TP or FP
        comment = request.form.get('comment', '')
        
        client = HostAgentClient(current_app.config.get('HOST_AGENT_URL'))
        result = client.submit_feedback(alert_id, label, comment)
        
        return jsonify(result)
    except Exception as e:
        logger.error(f"Error submitting feedback: {e}")
        return jsonify({'error': str(e)}), 500


@bp.route('/<alert_id>/dismiss', methods=['POST'])
def dismiss_alert(alert_id):
    """Dismiss alert"""
    try:
        client = HostAgentClient(current_app.config.get('HOST_AGENT_URL'))
        result = client.dismiss_alert(alert_id)
        if isinstance(result, dict) and result.get('error'):
            return jsonify(result), 502
        return jsonify({'success': True})
    except Exception as e:
        logger.error(f"Error dismissing alert: {e}")
        return jsonify({'error': str(e)}), 500
