"""
REST API for Host Agent
Provides interface for Flask dashboard and external systems
"""
import logging
import json
import socket
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from flask import Flask, jsonify, request
from typing import Dict, Any, Optional
from datetime import datetime, timedelta, timezone

from utils.alert_manager import Alert

# Indian Standard Time (IST = UTC+5:30)
IST = timezone(timedelta(hours=5, minutes=30))


class HostAgentAPI:
    """Flask-based REST API for host agent"""
    
    def __init__(self, host: str = 'localhost', port: int = 5001, enable_demo_api: bool = False):
        """
        Initialize API
        
        Args:
            host: API host
            port: API port
        """
        self.app = Flask(__name__)
        self.host = host
        self.port = port
        self.enable_demo_api = enable_demo_api
        self.logger = logging.getLogger(__name__)
        
        # References to core components (set by main.py)
        self.packet_sniffer = None
        self.flow_aggregator = None
        self.inference_engine = None
        self.alert_manager = None
        self.metrics_collector = None
        self.config_manager = None

        # Optional: local device event store + syncer for admin-panel ingestion.
        # These are attached by ids_runtime/main.py when available.
        self.event_store = None
        self.event_syncer = None
        self.device_id = None

        # Best-effort reverse DNS cache for UI friendliness.
        # Important: this must NEVER block request threads.
        self._dns_cache: Dict[str, Dict[str, Any]] = {}
        self._dns_lock = threading.Lock()
        self._dns_pending = set()
        self._dns_executor = ThreadPoolExecutor(max_workers=4)
        self._dns_ttl_seconds = 60 * 60  # 1 hour
        
        # Register routes
        self._register_routes()
        
        # Error handling
        @self.app.errorhandler(404)
        def not_found(error):
            return jsonify({'error': 'Not found'}), 404
        
        @self.app.errorhandler(500)
        def internal_error(error):
            # Keep the response generic, but log enough detail to debug.
            try:
                self.logger.error(
                    "Internal API error on %s %s: %s",
                    request.method,
                    request.path,
                    error,
                    exc_info=True,
                )
            except Exception:
                self.logger.error(f"Internal API error: {error}")
            return jsonify({'error': 'Internal server error'}), 500

    def _get_cached_domain(self, ip: str) -> Optional[str]:
        if not ip:
            return None
        now = time.time()
        with self._dns_lock:
            entry = self._dns_cache.get(ip)
            if not entry:
                return None
            ts = entry.get('ts', 0)
            if (now - ts) > self._dns_ttl_seconds:
                # expired
                self._dns_cache.pop(ip, None)
                return None
            return entry.get('domain')

    def _schedule_dns_lookup(self, ip: str) -> None:
        if not ip:
            return

        with self._dns_lock:
            if ip in self._dns_pending:
                return
            self._dns_pending.add(ip)

        def _job():
            domain = None
            try:
                # Reverse DNS; can be slow, so it runs in thread pool.
                domain = socket.gethostbyaddr(ip)[0]
            except Exception:
                domain = None
            finally:
                with self._dns_lock:
                    self._dns_cache[ip] = {'domain': domain, 'ts': time.time()}
                    self._dns_pending.discard(ip)

        try:
            self._dns_executor.submit(_job)
        except Exception:
            with self._dns_lock:
                self._dns_pending.discard(ip)
    
    def _register_routes(self):
        """Register all API routes"""
        
        # Status endpoints
        @self.app.route('/api/status', methods=['GET'])
        def get_status():
            """Get system status"""
            try:
                running = False
                interface = 'None'
                flows_active = 0

                if self.packet_sniffer:
                    interface = getattr(self.packet_sniffer, 'interface', 'None')
                    # Prefer helper if available; fall back to thread
                    if hasattr(self.packet_sniffer, 'is_running'):
                        running = self.packet_sniffer.is_running()
                    else:
                        thread_ref = getattr(self.packet_sniffer, 'sniffer_thread', None)
                        running = thread_ref.is_alive() if thread_ref else False

                if self.flow_aggregator and hasattr(self.flow_aggregator, 'flows'):
                    flows_active = len(self.flow_aggregator.flows)
                
                return jsonify({
                    'status': 'running' if running else 'stopped',
                    'interface': interface,
                    'flows_active': flows_active,
                    'timestamp': datetime.now(IST).isoformat()
                })
            except Exception as e:
                self.logger.error(f"Error getting status: {e}")
                return jsonify({'error': str(e)}), 500
        
        # Metrics endpoints
        @self.app.route('/api/metrics', methods=['GET'])
        def get_metrics():
            """Get system metrics"""
            try:
                if not self.metrics_collector:
                    # Return a stable shape with a warming_up hint so the
                    # dashboard can render without showing "agent unavailable".
                    return jsonify(
                        {
                            'warming_up': True,
                            'timestamp': datetime.now(IST).isoformat(),
                            'packets_captured': 0,
                            'flows_processed': 0,
                            'active_flows': 0,
                            'anomalous_flows_observed': 0,
                            'unusual_flows_observed': 0,
                            'suspicious_flows_observed': 0,
                            'attacks_confirmed': 0,
                        }
                    )
                
                return jsonify(self.metrics_collector.get_current_metrics())
            except Exception as e:
                self.logger.error(f"Error getting metrics: {e}")
                return jsonify({'error': str(e)}), 500
        
        @self.app.route('/api/metrics/history', methods=['GET'])
        def get_metrics_history():
            """Get metrics history"""
            try:
                count = request.args.get('count', 100, type=int)
                if not self.metrics_collector:
                    return jsonify({'history': []})
                return jsonify({'history': self.metrics_collector.get_metrics_history(count)})
            except Exception as e:
                self.logger.error(f"Error getting metrics history: {e}")
                return jsonify({'error': str(e)}), 500
        
        @self.app.route('/api/statistics', methods=['GET'])
        def get_statistics():
            """Get detection statistics"""
            try:
                if not self.metrics_collector:
                    return jsonify(
                        {
                            'warming_up': True,
                            'detection': {
                                'total_flows': 0,
                                'anomalous_flows': 0,
                                'attack_flows': 0,
                                'attack_types': {},
                            },
                            'performance': {},
                            'alerts': {},
                        }
                    )
                
                return jsonify({
                    'detection': self.metrics_collector.get_statistics(),
                    'performance': self.metrics_collector.get_performance_summary(),
                    'alerts': self.alert_manager.get_statistics() if self.alert_manager else {}
                })
            except Exception as e:
                self.logger.error(f"Error getting statistics: {e}")
                return jsonify({'error': str(e)}), 500

        @self.app.route('/api/review_flows', methods=['GET'])
        def get_review_flows():
            """Get AE-only review queue items.

            These are flows where behavior looks unusual compared to learned normal
            activity (AE), but the attack classifier did not match a known pattern.
            """
            try:
                if not self.metrics_collector or not hasattr(self.metrics_collector, 'get_review_flows'):
                    return jsonify({'items': [], 'count': 0, 'warming_up': True})
                limit = request.args.get('limit', 25, type=int)
                items = self.metrics_collector.get_review_flows(limit=limit)
                return jsonify({'items': items, 'count': len(items)})
            except Exception as e:
                self.logger.error(f"Error getting review flows: {e}")
                return jsonify({'error': str(e)}), 500
        
        # Alert endpoints
        @self.app.route('/api/alerts', methods=['GET'])
        def get_alerts():
            """Get recent alerts"""
            try:
                if not self.alert_manager:
                    return jsonify({'alerts': [], 'total': 0, 'count': 0, 'warming_up': True})
                count = request.args.get('count', 50, type=int)
                offset = request.args.get('offset', 0, type=int)
                attack_type = request.args.get('attack_type', None, type=str)
                
                alerts = self.alert_manager.get_recent_alerts(
                    count=count,
                    offset=offset,
                    filter_attack_type=attack_type
                )
                
                return jsonify({
                    'alerts': alerts,
                    'total': self.alert_manager.stats['total_alerts'],
                    'count': len(alerts)
                })
            except Exception as e:
                self.logger.error(f"Error getting alerts: {e}")
                return jsonify({'error': str(e)}), 500
        
        @self.app.route('/api/alerts/<alert_id>', methods=['GET'])
        def get_alert(alert_id):
            """Get specific alert"""
            try:
                if not self.alert_manager:
                    return jsonify({'error': 'Alert manager not available (agent warming up)'}), 503
                alert = self.alert_manager.get_alert(alert_id)
                if not alert:
                    return jsonify({'error': 'Alert not found'}), 404
                return jsonify(alert.to_dict())
            except Exception as e:
                self.logger.error(f"Error getting alert: {e}")
                return jsonify({'error': str(e)}), 500
        
        @self.app.route('/api/alerts/<alert_id>/feedback', methods=['POST'])
        def submit_feedback(alert_id):
            """Submit feedback for alert"""
            try:
                data = request.get_json()
                verdict = data.get('verdict')  # 'TP' or 'FP'
                comment = data.get('comment')
                
                success = self.alert_manager.mark_alert_feedback(alert_id, verdict, comment)
                
                if success:
                    return jsonify({'success': True})
                else:
                    return jsonify({'error': 'Failed to record feedback'}), 400
            except Exception as e:
                self.logger.error(f"Error submitting feedback: {e}")
                return jsonify({'error': str(e)}), 500
        
        @self.app.route('/api/alerts/<alert_id>/dismiss', methods=['POST'])
        def dismiss_alert(alert_id):
            """Dismiss an alert"""
            try:
                self.alert_manager.dismiss_alert(alert_id)
                return jsonify({'success': True})
            except Exception as e:
                self.logger.error(f"Error dismissing alert: {e}")
                return jsonify({'error': str(e)}), 500
        
        @self.app.route('/api/alerts/critical', methods=['GET'])
        def get_critical_alerts():
            """Get critical alerts"""
            try:
                threshold = request.args.get('threshold', 0.8, type=float)
                if not self.alert_manager:
                    return jsonify({'alerts': []})
                alerts = self.alert_manager.get_critical_alerts(threshold)
                return jsonify({'alerts': alerts})
            except Exception as e:
                self.logger.exception("Error getting critical alerts")
                return jsonify({'error': str(e)}), 500

        @self.app.route('/api/explainability/shap_summary', methods=['GET'])
        def shap_summary():
            """Get global SHAP feature summary over the last N minutes."""
            try:
                minutes = request.args.get('minutes', 10, type=int)
                top_k = request.args.get('top_k', 8, type=int)
                if not self.alert_manager:
                    return jsonify({'minutes': minutes, 'alerts_considered': 0, 'top_features': []})
                return jsonify(self.alert_manager.get_shap_summary(minutes=minutes, top_k=top_k))
            except Exception as e:
                self.logger.exception("Error getting SHAP summary")
                return jsonify({'error': str(e)}), 500
        
        # Flow endpoints
        @self.app.route('/api/flows', methods=['GET'])
        def get_flows():
            """Get active flows"""
            try:
                limit = request.args.get('limit', 50, type=int)
                limit = max(1, min(int(limit), 500))
                resolve_dns = request.args.get('resolve_dns', 0, type=int) == 1

                if not self.flow_aggregator:
                    return jsonify({'flows': [], 'count': 0})

                # Prefer explicit helper if present; fall back to snapshot of all flows
                if hasattr(self.flow_aggregator, 'get_active_flows'):
                    flows = self.flow_aggregator.get_active_flows()
                else:
                    flows = self.flow_aggregator.get_all_flows()

                # Ensure JSON-safe payloads. Some implementations return a dict keyed by a 5-tuple.
                # Flask's jsonify cannot serialize tuple keys.
                normalized = []
                if isinstance(flows, dict):
                    for key, value in flows.items():
                        src_ip = dst_ip = None
                        src_port = dst_port = protocol = None
                        if isinstance(key, (tuple, list)) and len(key) >= 5:
                            src_ip, dst_ip, src_port, dst_port, protocol = key[:5]
                        else:
                            # Fallback: best-effort stringify
                            src_ip = str(key)

                        v = value or {}
                        packets = v.get('packets') if isinstance(v, dict) else None
                        fwd = v.get('fwd_packets') if isinstance(v, dict) else None
                        bwd = v.get('bwd_packets') if isinstance(v, dict) else None

                        dst_domain = None
                        if resolve_dns and isinstance(dst_ip, str) and dst_ip:
                            dst_domain = self._get_cached_domain(dst_ip)
                            if dst_domain is None:
                                self._schedule_dns_lookup(dst_ip)

                        normalized.append({
                            'src_ip': src_ip,
                            'dst_ip': dst_ip,
                            'src_port': src_port,
                            'dst_port': dst_port,
                            'protocol': protocol,
                            'dst_domain': dst_domain,
                            'start_time': (v.get('start_time') if isinstance(v, dict) else None),
                            'last_update': (v.get('last_update') if isinstance(v, dict) else None),
                            'packets_count': (len(packets) if isinstance(packets, list) else None),
                            'fwd_packets_count': (len(fwd) if isinstance(fwd, list) else None),
                            'bwd_packets_count': (len(bwd) if isinstance(bwd, list) else None),
                        })
                elif isinstance(flows, list):
                    normalized = flows
                else:
                    normalized = []

                # Most recent first; then limit
                try:
                    normalized.sort(key=lambda f: (f.get('last_update') or 0), reverse=True)
                except Exception:
                    pass
                normalized = normalized[:limit]

                return jsonify({'flows': normalized, 'count': len(normalized)})
            except Exception as e:
                self.logger.error(f"Error getting flows: {e}")
                return jsonify({'error': str(e)}), 500
        
        # Packet tracking endpoints
        @self.app.route('/api/packets', methods=['GET'])
        def get_packets():
            """Get recent packets"""
            try:
                limit = request.args.get('limit', 100, type=int)
                limit = max(1, min(int(limit), 1000))
                resolve_dns = request.args.get('resolve_dns', 0, type=int) == 1
                
                if not self.packet_sniffer:
                    return jsonify({'packets': [], 'count': 0})
                
                # Get recent packets from packet sniffer
                packets = []
                if hasattr(self.packet_sniffer, 'get_recent_packets'):
                    packets = self.packet_sniffer.get_recent_packets(limit=limit)
                else:
                    # Fallback: try to get from packet queue if accessible
                    try:
                        queue_size = self.packet_sniffer.packet_queue.qsize()
                        packets_to_get = min(limit, queue_size)
                        packets = []
                        for _ in range(packets_to_get):
                            try:
                                packet = self.packet_sniffer.packet_queue.get_nowait()
                                packets.append(packet)
                                # Put it back for other consumers
                                self.packet_sniffer.packet_queue.put_nowait(packet)
                            except:
                                break
                    except:
                        packets = []
                
                if resolve_dns and isinstance(packets, list):
                    enriched = []
                    for pkt in packets:
                        if not isinstance(pkt, dict):
                            enriched.append(pkt)
                            continue

                        dst_ip = pkt.get('dst_ip')
                        dst_domain = None
                        if isinstance(dst_ip, str) and dst_ip:
                            dst_domain = self._get_cached_domain(dst_ip)
                            if dst_domain is None:
                                self._schedule_dns_lookup(dst_ip)

                        # Avoid mutating packet objects that might be referenced elsewhere.
                        pkt_out = dict(pkt)
                        pkt_out['dst_domain'] = dst_domain
                        enriched.append(pkt_out)
                    packets = enriched

                return jsonify({'packets': packets, 'count': len(packets)})
            except Exception as e:
                self.logger.error(f"Error getting packets: {e}")
                return jsonify({'error': str(e)}), 500
        
        # Configuration endpoints
        @self.app.route('/api/config', methods=['GET'])
        def get_config():
            """Get current configuration"""
            try:
                config = self.config_manager.get_config() if self.config_manager else {}
                return jsonify(config)
            except Exception as e:
                self.logger.error(f"Error getting config: {e}")
                return jsonify({'error': str(e)}), 500
        
        @self.app.route('/api/config', methods=['POST'])
        def update_config():
            """Update configuration"""
            try:
                data = request.get_json()
                success = self.config_manager.update_config(data) if self.config_manager else False
                
                if success:
                    return jsonify({'success': True})
                else:
                    return jsonify({'error': 'Failed to update config'}), 400
            except Exception as e:
                self.logger.error(f"Error updating config: {e}")
                return jsonify({'error': str(e)}), 500
        
        # Health check
        @self.app.route('/health', methods=['GET'])
        def health_check():
            """Health check endpoint"""
            return jsonify({'status': 'healthy'})

        # Demo endpoints (opt-in; for safe UI demos)
        if self.enable_demo_api:
            @self.app.route('/api/demo/enabled', methods=['GET'])
            def demo_enabled():
                return jsonify({'enabled': True})

            @self.app.route('/api/demo/inject_alert', methods=['POST'])
            def demo_inject_alert():
                """Inject a synthetic alert for demo purposes.

                This does NOT generate packets or perform any real attack; it only pushes
                a fabricated alert into the alert manager so the dashboard can be tested.
                """
                try:
                    if not self.alert_manager:
                        return jsonify({'error': 'Alert manager not available'}), 503
                    if not self.metrics_collector:
                        return jsonify({'error': 'Metrics collector not available'}), 503

                    payload = request.get_json(silent=True) or {}

                    attack_type = str(payload.get('attack_type', 'Port Scan'))
                    confidence = float(payload.get('confidence', 0.95))
                    confidence = max(0.0, min(1.0, confidence))

                    # Keep to known labels for charts; allow others but they won't chart.
                    known = {'DDoS', 'Port Scan', 'Bot', 'Brute Force', 'Web Attack', 'API Abuse'}
                    if attack_type not in known:
                        attack_type = 'Port Scan'

                    flow = payload.get('flow') or {}
                    flow_meta = {
                        'src_ip': str(flow.get('src_ip', '192.168.1.100')),
                        'dst_ip': str(flow.get('dst_ip', '192.168.1.2')),
                        'src_port': int(flow.get('src_port', 44444)),
                        'dst_port': int(flow.get('dst_port', 80)),
                        'protocol': int(flow.get('protocol', 6)),
                    }

                    detection = {
                        'traffic_state': 'Suspicious',
                        'anomaly_percentile_band': '≥P99.5',
                        'is_anomaly': True,
                        'is_anomalous': True,
                        'attack_type': attack_type,
                        'attack_type_raw': attack_type,
                        'classifier_confidence': confidence,
                        'confidence': confidence,
                        'taxonomy_level': 'Critical Attack' if confidence >= 0.95 else 'Confirmed Attack',
                        'taxonomy_rationale': 'Demo injected classifier-confirmed attack.',
                        'is_attack': True,
                        'reconstruction_error': float(payload.get('reconstruction_error', 0.99)),
                    }

                    alert = Alert(
                        flow_id=str(payload.get('flow_id', f"demo-{datetime.now(IST).isoformat()}")),
                        flow_data=flow_meta,
                        detection_result=detection,
                        explanation=payload.get('explanation') or {},
                    )

                    self.alert_manager.add_alert(alert)
                    try:
                        if hasattr(self.metrics_collector, 'record_traffic_state'):
                            self.metrics_collector.record_traffic_state('Suspicious')
                        if hasattr(self.metrics_collector, 'record_suspicious_classified'):
                            self.metrics_collector.record_suspicious_classified()
                        if hasattr(self.metrics_collector, 'record_confirmed_attack'):
                            self.metrics_collector.record_confirmed_attack(attack_type=attack_type, confidence=confidence)
                    except Exception:
                        pass

                    return jsonify({'success': True, 'alert': alert.to_dict()})
                except Exception as e:
                    self.logger.exception('Demo alert injection failed')
                    return jsonify({'error': str(e)}), 500

            @self.app.route('/api/demo/inject_event', methods=['POST'])
            def demo_inject_event():
                """Inject a synthetic *device event* and enqueue sync to admin UI.

                This is the recommended demo path when you want the admin UI to receive
                the alert/event as if it happened on a remote device.

                Requires:
                - ids_runtime/main.py attaches event_store + event_syncer
                - ENABLE_EVENT_SYNC=1 and ADMIN_SERVER_EVENTS_URL set to your admin server
                """
                try:
                    if not self.event_store:
                        return jsonify({'error': 'event_store not available'}), 503
                    if not self.event_syncer:
                        return jsonify({'error': 'event_syncer not available'}), 503

                    payload = request.get_json(silent=True) or {}

                    attack_type = str(payload.get('attack_type', 'API Abuse'))
                    confidence = float(payload.get('confidence', 0.95))
                    confidence = max(0.0, min(1.0, confidence))

                    flow = payload.get('flow') or {}
                    flow_meta = {
                        'src_ip': str(flow.get('src_ip', '192.168.1.100')),
                        'dst_ip': str(flow.get('dst_ip', '192.168.1.2')),
                        'src_port': int(flow.get('src_port', 44444)),
                        'dst_port': int(flow.get('dst_port', 443)),
                        'protocol': int(flow.get('protocol', 6)),
                    }

                    detection = {
                        'traffic_state': 'Suspicious',
                        'anomaly_percentile_band': '≥P99.5',
                        'attack_type': attack_type,
                        'attack_type_raw': attack_type,
                        'classifier_confidence': confidence,
                        'confidence': confidence,
                        'taxonomy_level': 'Critical Attack' if confidence >= 0.95 else 'Confirmed Attack',
                        'taxonomy_rationale': 'Demo injected device event (simulated remote detection).',
                        'classified': True,
                        'is_attack': True,
                        'is_anomaly': True,
                        'is_anomalous': True,
                        'verdict': attack_type,
                        'reconstruction_error': float(payload.get('reconstruction_error', 0.99)),
                    }

                    device_id = self.device_id or 'unknown-device'
                    event_type = str(payload.get('event_type') or 'confirmed_attack')
                    flow_id = str(payload.get('flow_id') or f"demo-{device_id}-{datetime.now(IST).isoformat()}")

                    event_payload = {
                        'flow': flow_meta,
                        'detection': detection,
                    }

                    event_id = self.event_store.add_event(
                        event_type=event_type,
                        device_id=device_id,
                        flow_id=flow_id,
                        timestamp=time.time(),
                        payload=event_payload,
                    )
                    self.event_syncer.enqueue_event_id(event_id)

                    # Optional: also show it locally in the dashboard alerts.
                    try:
                        if self.alert_manager:
                            alert = Alert(
                                flow_id=flow_id,
                                flow_data=flow_meta,
                                detection_result=detection,
                                explanation=payload.get('explanation') or {},
                            )
                            self.alert_manager.add_alert(alert)
                    except Exception:
                        pass

                    return jsonify({'success': True, 'event_id': event_id, 'flow_id': flow_id})
                except Exception as e:
                    self.logger.exception('Demo event injection failed')
                    return jsonify({'error': str(e)}), 500
    
    def run(self, debug: bool = False):
        """Start API server"""
        self.logger.info(f"Starting API server on {self.host}:{self.port}")
        self.app.run(host=self.host, port=self.port, debug=debug, threaded=True, use_reloader=False)
    
    def get_app(self):
        """Get Flask app (for deployment)"""
        return self.app
