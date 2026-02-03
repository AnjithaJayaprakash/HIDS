"""
Configuration routes
"""
from flask import Blueprint, render_template, request, jsonify, current_app
from ..client import HostAgentClient
import logging


bp = Blueprint('config', __name__, url_prefix='/config')
logger = logging.getLogger(__name__)


@bp.route('/')
def config_page():
    """Configuration page"""
    try:
        client = HostAgentClient(current_app.config.get('HOST_AGENT_URL'))
        
        config = client.get_config()
        
        return render_template('config.html', config=config)
    except Exception as e:
        logger.error(f"Error in config_page: {e}")
        return render_template('config.html', error=str(e))


@bp.route('/update', methods=['POST'])
def update_config():
    """Update configuration"""
    try:
        data = request.get_json()
        
        client = HostAgentClient(current_app.config.get('HOST_AGENT_URL'))
        result = client.update_config(data)
        
        return jsonify(result)
    except Exception as e:
        logger.error(f"Error updating config: {e}")
        return jsonify({'error': str(e)}), 500
