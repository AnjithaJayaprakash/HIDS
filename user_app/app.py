"""User-facing local dashboard ("desktop app") for the IDS runtime.

Runs as a local Flask web app (easy to ship + works on Windows).
- Shows packets/sec, last anomaly info, and anomaly score over time
- Shows recent packets
- Shows local SQLite event history

Run:
  python -m user_app.app

Env:
  HOST_AGENT_URL=http://127.0.0.1:5001
    LOCAL_EVENTS_DB=C:/path/to/events.db
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

from flask import Flask, jsonify, render_template, request

# If launched as a script (python user_app/app.py), ensure repo root is on sys.path
# so imports like `ids_runtime.*` resolve.
if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from ids_runtime.utils.event_store import LocalEventStore

from .client import HostAgentClient


def create_app() -> Flask:
    app = Flask(__name__, template_folder='templates', static_folder='static')

    host_agent_url = os.environ.get('HOST_AGENT_URL', 'http://127.0.0.1:5001')
    app.config['HOST_AGENT_URL'] = host_agent_url
    app.config['HOST_AGENT_CLIENT'] = HostAgentClient(host_agent_url)

    local_db = Path(os.environ.get('LOCAL_EVENTS_DB', str(Path.home() / '.ids_runtime' / 'events.db')))
    app.config['LOCAL_EVENTS_DB'] = str(local_db)

    @app.route('/')
    def home():
        return render_template('dashboard_modern.html')

    @app.route('/history')
    def history():
        return render_template('history.html')

    @app.route('/alerts')
    def alerts():
        return render_template('alerts.html')

    # Proxy API (same-origin for browser)
    @app.route('/api/realtime/metrics')
    def api_metrics():
        client: HostAgentClient = app.config['HOST_AGENT_CLIENT']
        return jsonify(client.get_metrics())

    @app.route('/api/realtime/metrics/history')
    def api_metrics_history():
        client: HostAgentClient = app.config['HOST_AGENT_CLIENT']
        count = request.args.get('count', 120, type=int)
        return jsonify(client.get_metrics_history(count=count))

    @app.route('/api/realtime/packets')
    def api_packets():
        client: HostAgentClient = app.config['HOST_AGENT_CLIENT']
        limit = request.args.get('limit', 50, type=int)
        resolve_dns = request.args.get('resolve_dns', 1, type=int) == 1
        return jsonify(client.get_packets(limit=limit, resolve_dns=resolve_dns))

    @app.route('/api/realtime/flows')
    def api_flows():
        client: HostAgentClient = app.config['HOST_AGENT_CLIENT']
        limit = request.args.get('limit', 25, type=int)
        resolve_dns = request.args.get('resolve_dns', 1, type=int) == 1
        return jsonify(client.get_flows(limit=limit, resolve_dns=resolve_dns))

    @app.route('/api/realtime/alerts')
    def api_alerts():
        client: HostAgentClient = app.config['HOST_AGENT_CLIENT']
        count = request.args.get('count', 20, type=int)
        return jsonify(client.get_alerts(count=count))

    @app.route('/api/realtime/shap_summary')
    def api_shap_summary():
        client: HostAgentClient = app.config['HOST_AGENT_CLIENT']
        return jsonify(client.get_shap_summary())

    # Local history API
    @app.route('/api/local/events')
    def api_local_events():
        status = request.args.get('status')
        limit = request.args.get('limit', 100, type=int)
        store = LocalEventStore(Path(app.config['LOCAL_EVENTS_DB']))
        try:
            events = store.list_events(status=status, limit=limit)
            items = [
                {
                    'id': e.id,
                    'event_type': e.event_type,
                    'flow_id': e.flow_id,
                    'timestamp': e.timestamp,
                    'status': e.status,
                    'payload': e.payload,
                }
                for e in events
            ]
            return jsonify({'events': items, 'count': len(items)})
        finally:
            store.close()

    return app


if __name__ == '__main__':
    app = create_app()
    host = os.environ.get('USER_APP_HOST', '127.0.0.1')
    port = int(os.environ.get('USER_APP_PORT', '5002'))
    debug = os.environ.get('USER_APP_DEBUG', '').lower() in ('1', 'true', 'yes')
    app.run(host=host, port=port, debug=debug)
