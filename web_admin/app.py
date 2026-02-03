"""
Flask Web Admin Dashboard for HIDS
Main application entry point
"""
import logging
import os
from flask import Flask, render_template, redirect, url_for, request
from flask_cors import CORS
from pathlib import Path

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)


def create_app():
    """Create and configure Flask application"""
    
    app = Flask(__name__, 
               template_folder='templates',
               static_folder='static')
    
    # Configuration
    app.config['SECRET_KEY'] = os.environ.get('SECRET_KEY', 'dev-key-change-in-production')
    app.config['DEBUG'] = os.environ.get('FLASK_ENV') == 'development'
    
    # CORS setup
    CORS(app, resources={r"/api/*": {"origins": ["localhost", "127.0.0.1"]}})
    
    # API configuration
    HOST_AGENT_URL = os.environ.get('HOST_AGENT_URL', 'http://127.0.0.1:5001')
    app.config['HOST_AGENT_URL'] = HOST_AGENT_URL
    
    logger.info(f"Flask app configured")
    logger.info(f"Host Agent URL: {HOST_AGENT_URL}")

    # Admin event DB: initialize once at startup (and run a small cleanup).
    # This avoids ambiguity about which process has the latest DB policy code.
    try:
        from .storage.event_db import AdminEventDB
    except ImportError:
        from web_admin.storage.event_db import AdminEventDB

    db_path = Path(app.root_path) / 'data' / 'admin_events.db'
    db = AdminEventDB(db_path)
    try:
        cleaned = db.suppress_pending_benign_reviews()
        if cleaned:
            logger.info('Auto-suppressed %d pending BENIGN review events', cleaned)
    except Exception:
        logger.exception('Failed to auto-suppress pending BENIGN review events')
    app.config['ADMIN_EVENT_DB'] = db
    
    # Register blueprints
    # Support both `python -m web_admin.app` (package) and `python web_admin/app.py` (script).
    try:
        from .routes import dashboard, alerts, analytics, config, csv_analysis, realtime
        from .routes.admin_events import bp as admin_events_bp
        from .routes.events_api import bp as events_api_bp
        from .routes.auth import bp as auth_bp
        from .routes.supabase_data import bp as supabase_data_bp
    except ImportError:
        from web_admin.routes import dashboard, alerts, analytics, config, csv_analysis, realtime
        from web_admin.routes.admin_events import bp as admin_events_bp
        from web_admin.routes.events_api import bp as events_api_bp
        from web_admin.routes.auth import bp as auth_bp
        from web_admin.routes.supabase_data import bp as supabase_data_bp
    
    app.register_blueprint(auth_bp)
    app.register_blueprint(dashboard.bp)
    app.register_blueprint(alerts.bp)
    app.register_blueprint(analytics.bp)
    app.register_blueprint(config.bp)
    app.register_blueprint(csv_analysis.bp)
    app.register_blueprint(realtime.bp)
    app.register_blueprint(admin_events_bp)
    app.register_blueprint(events_api_bp)
    app.register_blueprint(supabase_data_bp)
    
    # Error handlers
    @app.errorhandler(404)
    def not_found(e):
        return render_template('404.html'), 404
    
    @app.errorhandler(500)
    def server_error(e):
        logger.error(f"Server error: {e}")
        return render_template('500.html'), 500
    
    # Home redirect
    @app.route('/')
    def index():
        return redirect(url_for('dashboard.dashboard'))
    
    logger.info("Flask app created successfully")
    return app


if __name__ == '__main__':
    app = create_app()
    host = os.environ.get('WEB_ADMIN_HOST', 'localhost')
    port = int(os.environ.get('WEB_ADMIN_PORT', '5000'))
    debug = os.environ.get('WEB_ADMIN_DEBUG', '').lower() in ('1', 'true', 'yes')
    if os.environ.get('FLASK_ENV') == 'development':
        debug = True
    app.run(host=host, port=port, debug=debug)
