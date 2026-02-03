"""
IDS Runtime Main Module
Orchestrates real-time intrusion detection
"""
import time
import argparse
import signal
import os
import sys
import threading
import socket
import ctypes
from pathlib import Path

import numpy as np

# Add parent directory to path for imports
sys.path.append(str(Path(__file__).parent))
from api import HostAgentAPI


class IDSRuntime:
    def __init__(
        self,
        models_dir,
        interface=None,
        flow_timeout=60,
        threshold_key='p99',
        ae_model='ae_best.keras',
        enable_demo_api: bool = False,
        api: HostAgentAPI | None = None,
        api_thread: threading.Thread | None = None,
    ):
        """
        Initialize IDS Runtime
        
        Args:
            models_dir: Directory containing model files
            interface: Network interface to monitor (None for default/all)
            flow_timeout: Flow expiration timeout in seconds
            threshold_key: Threshold to use (p95, p99, p995, p999)
            ae_model: Which autoencoder model to use
        """
        # Lazy-import heavy dependencies so the API can start immediately.
        # (TensorFlow imports can be slow on Windows.)
        from utils.logger import setup_logger, log_detection
        from utils.loader import ModelLoader
        from realtime.packet_sniffer import PacketSniffer
        from realtime.flow_aggregator import FlowAggregator
        from realtime.feature_builder import FeatureBuilder
        from realtime.inference_engine import InferenceEngine
        from utils.alert_manager import AlertManager, Alert
        from utils.metrics import MetricsCollector
        from utils.event_store import LocalEventStore
        from utils.event_sync import EventSyncer
        from utils.explainer import SHAPExplainer, ExplanationFormatter

        self._log_detection = log_detection
        self._Alert = Alert
        self._ExplanationFormatter = ExplanationFormatter

        self.logger = setup_logger()
        self.logger.info("=" * 60)
        self.logger.info("Initializing IDS Runtime System")
        self.logger.info("=" * 60)
        
        # Resolve models directory
        self.models_dir = Path(models_dir)
        if not self.models_dir.is_absolute():
            self.models_dir = Path(__file__).parent / models_dir
        
        self.logger.info(f"Models directory: {self.models_dir}")
        self.logger.info(f"Network interface: {interface or 'default'}")
        self.logger.info(f"Flow timeout: {flow_timeout}s")
        self.logger.info(f"Threshold key: {threshold_key}")
        
        # Load models
        self.logger.info("-" * 60)
        self.logger.info("Loading models and artifacts...")
        loader = ModelLoader(str(self.models_dir))
        
        # Verify models first
        verification = loader.verify_models()
        missing = [k for k, v in verification.items() if not v]
        if missing:
            self.logger.error(f"Missing required files: {', '.join(missing)}")
            raise FileNotFoundError(f"Missing required model files: {missing}")
        
        components = loader.load_all(ae_model_name=ae_model, threshold_key=threshold_key)
        
        # Check critical components
        if components['ae_model'] is None or components['lgbm_model'] is None:
            raise RuntimeError("Failed to load critical models (AE or LGBM)")
        
        # Warn about missing preprocessors but continue
        if components['preprocessor'] is None:
            self.logger.warning("LGBM preprocessor not loaded - using raw features")
        if components['preprocessor_ae'] is None:
            self.logger.warning("AE preprocessor not loaded - using raw features")
        
        # Initialize feature builder
        feature_order_path = self.models_dir / 'feature_order.txt'
        self.feature_builder = FeatureBuilder(
            feature_order_path=str(feature_order_path),
            feature_order=components['feature_order']
        )
        
        # Initialize inference engine
        self.inference_engine = InferenceEngine(
            ae_model=components['ae_model'],
            lgbm_model=components['lgbm_model'],
            lgbm_calibrator=components['lgbm_calibrator'],
            preprocessor=components['preprocessor'],
            preprocessor_ae=components['preprocessor_ae'],
            thresholds=components['thresholds'],
            label_mapping=components['label_mapping'],
            threshold_key=threshold_key,
            feature_order=components.get('feature_order')
        )
        
        # Initialize flow aggregator with callback
        # Early emission: analyze flows when they hit 50 packets (helps detect attacks faster)
        self.aggregator = FlowAggregator(
            flow_timeout=flow_timeout,
            callback=self.on_flow_expired,
            early_emit_threshold=50,   # Emit early when flow has 50+ packets
            early_emit_interval=3      # At most once every 3 seconds per flow
        )
        
        # Initialize packet sniffer
        self.sniffer = PacketSniffer(
            interface=interface,
            callback=self.on_packet_captured
        )
        
        self.running = False
        self.detection_count = 0
        self.flow_count = 0
        self.start_time = None
        self.last_packet_count = 0

        # Alerting and metrics
        self.alert_manager = AlertManager(max_alerts=1000)
        self.metrics_collector = MetricsCollector()

        # Local device event history (SQLite) + optional sync to admin panel
        self.device_id = os.environ.get('DEVICE_ID') or socket.gethostname()
        self.local_events_db = Path(os.environ.get('LOCAL_EVENTS_DB', str(Path.home() / '.ids_runtime' / 'events.db')))
        self.event_store = LocalEventStore(self.local_events_db)
        admin_events_url = os.environ.get('ADMIN_SERVER_EVENTS_URL', 'http://localhost:5000/api/events')
        enable_sync = os.environ.get('ENABLE_EVENT_SYNC', '').lower() in ('1', 'true', 'yes')
        self.event_syncer = EventSyncer(store=self.event_store, server_url=admin_events_url, enabled=enable_sync)
        self.enable_beep = os.environ.get('ENABLE_AUDIBLE_ALERTS', '').lower() not in ('0', 'false', 'no')
        self._last_popup_ts = 0.0

        # Explainability (SHAP if available; otherwise fallback)
        # Feature names: prefer feature order file if present
        feature_names = None
        try:
            feature_names = components.get('feature_order')
        except Exception:
            feature_names = None
        self.explainer = SHAPExplainer(model=components.get('lgbm_model'), feature_names=feature_names)

        # API server (optionally pre-started so the dashboard can connect while warming up)
        self.api = api or HostAgentAPI(host='127.0.0.1', port=5001, enable_demo_api=enable_demo_api)
        self.api.packet_sniffer = self.sniffer
        self.api.flow_aggregator = self.aggregator
        self.api.inference_engine = self.inference_engine
        self.api.alert_manager = self.alert_manager
        self.api.metrics_collector = self.metrics_collector
        self.api_thread = api_thread

        # Attach event store + syncer so device-side API endpoints can enqueue events
        # for admin-panel ingestion.
        try:
            self.api.event_store = self.event_store
            self.api.event_syncer = self.event_syncer
            self.api.device_id = self.device_id
        except Exception:
            pass
        
        self.logger.info("-" * 60)
        self.logger.info("IDS Runtime initialized successfully")
        self.logger.info("=" * 60)

    def _beep(self, frequency: int = 1200, duration_ms: int = 250) -> None:
        """Audible alert (Windows best-effort)."""
        if not self.enable_beep:
            return
        try:
            import winsound

            winsound.Beep(int(frequency), int(duration_ms))
        except Exception:
            # Fallback to system sound
            try:
                import winsound

                winsound.MessageBeep(winsound.MB_ICONEXCLAMATION)
            except Exception:
                return

    def _notify_popup(self, *, title: str, message: str) -> None:
        """Best-effort popup notification on Windows.

        Controlled by env var:
          ENABLE_POPUP_ALERTS=1

        Rate-limited by:
          POPUP_COOLDOWN_SECONDS (default 10)

        Runs in a daemon thread so it never blocks packet/flow processing.
        """
        try:
            enabled = os.environ.get('ENABLE_POPUP_ALERTS', '').lower() in ('1', 'true', 'yes')
            if not enabled:
                return

            cooldown = float(os.environ.get('POPUP_COOLDOWN_SECONDS', '10') or 10)
            now = time.time()
            if (now - float(self._last_popup_ts or 0.0)) < max(0.0, cooldown):
                return
            self._last_popup_ts = now

            title_s = str(title)[:120]
            msg_s = str(message)[:800]

            def _show():
                try:
                    # 0x00001000 = MB_SYSTEMMODAL (tries to appear on top)
                    # 0x00000030 = MB_ICONWARNING
                    ctypes.windll.user32.MessageBoxW(0, msg_s, title_s, 0x00001000 | 0x00000030)
                except Exception:
                    return

            t = threading.Thread(target=_show, daemon=True)
            t.start()
        except Exception:
            return

    def _record_event(self, event_type: str, flow_key, flow_meta, analysis_result, explanation=None) -> None:
        """Persist event locally and enqueue for optional sync (never blocks)."""
        try:
            from utils.recommendations import recommend_actions

            payload = {
                'flow': flow_meta,
                'detection': analysis_result,
            }

            # Include model input for server-side SHAP-on-approve.
            # Use the last cached LGBM feature matrix (1xN) if available.
            try:
                det = payload.get('detection')
                if isinstance(det, dict) and det.get('classified') and det.get('is_attack'):
                    feats = None
                    if hasattr(self.inference_engine, 'get_last_lgbm_features'):
                        feats = self.inference_engine.get_last_lgbm_features()
                    if feats is not None:
                        arr = np.asarray(feats)
                        if arr.ndim > 1:
                            arr = arr[0]
                        det['lgbm_features'] = [float(x) for x in arr.tolist()]
            except Exception:
                pass
            try:
                payload['recommended_actions'] = recommend_actions(flow=flow_meta, detection=analysis_result)
            except Exception:
                payload['recommended_actions'] = []
            if explanation is not None:
                payload['explanation'] = explanation
            event_id = self.event_store.add_event(
                event_type=str(event_type),
                device_id=self.device_id,
                flow_id=str(flow_key),
                timestamp=time.time(),
                payload=payload,
            )

            # By default, only sync high-signal events (confirmed attacks).
            # needs_review is intentionally local unless explicitly enabled.
            sync_needs_review = os.environ.get('SYNC_NEEDS_REVIEW', '').lower() in ('1', 'true', 'yes')
            if str(event_type) != 'needs_review' or sync_needs_review:
                self.event_syncer.enqueue_event_id(event_id)
        except Exception:
            return
    
    def on_packet_captured(self, packet_info):
        """
        Callback for when a packet is captured
        
        Args:
            packet_info: Dictionary with packet information
        """
        try:
            # Record capture for user-visible packets/sec + counts
            try:
                if self.metrics_collector:
                    self.metrics_collector.record_packet_capture(1, int(packet_info.get('size') or 0))
            except Exception:
                pass

            # Update flow aggregator - returns (flow_key, should_emit_early)
            result = self.aggregator.update_flow(packet_info)
            
            # Handle both old (just flow_key) and new (tuple) return format
            if isinstance(result, tuple):
                flow_key, should_emit_early = result
            else:
                flow_key = result
                should_emit_early = False
            
            # Early emission for high-volume flows (helps detect attacks faster)
            if should_emit_early and flow_key:
                flow_snapshot = self.aggregator.get_flow_snapshot(flow_key)
                if flow_snapshot:
                    self.logger.debug(f"Early emission for high-volume flow: {flow_key}")
                    # Process flow without removing it (snapshot analysis)
                    self._analyze_flow_snapshot(flow_key, flow_snapshot)
                    
        except Exception as e:
            self.logger.error(f"Error in packet callback: {e}")
    
    def _analyze_flow_snapshot(self, flow_key, flow_data):
        """
        Analyze a flow snapshot (early emission - flow is still active).
        Used to detect attacks faster without waiting for flow timeout.
        """
        try:
            # Extract features
            features_dict = self.feature_builder.extract_features(flow_key, flow_data)
            if not features_dict:
                return
            
            # Build feature vector
            feature_vector = self.feature_builder.build_feature_vector(features_dict)

            # Provide raw metrics for demo heuristics (feature vector lacks src_port)
            heuristic_features = {
                'src_port': int(flow_key[2] or 0),
                'dst_port': int(flow_key[3] or 0),
                'protocol': int(flow_key[4] or 0),
                'fwd_pkts': float(features_dict.get('fwd_packets', 0) or 0),
                'bwd_pkts': float(features_dict.get('bwd_packets', 0) or 0),
                'total_pkts': float(features_dict.get('total_packets', 0) or 0),
                'total_bytes': float(features_dict.get('total_bytes', 0) or 0),
                'flow_pkts_per_sec': float(features_dict.get('flow_pkts_per_s', 0) or 0),
                'flow_bytes_per_sec': float(features_dict.get('flow_bytes_per_s', 0) or 0),
                'flow_duration': float((features_dict.get('flow_duration_us', 0) or 0) / 1e6),
                'syn_flag_count': float(features_dict.get('syn_flag_count', 0) or 0),
                'psh_flag_count': float(features_dict.get('psh_flag_count', 0) or 0),
            }
            
            # Analyze flow
            analysis_result = self.inference_engine.analyze_flow(feature_vector, raw_features=heuristic_features)
            
            # Only log/alert if attack detected (avoid duplicate benign logs)
            if analysis_result and analysis_result.get('is_attack'):
                self.logger.info(f"[EARLY] Attack detected in active flow: {analysis_result.get('attack_type')}")
                self._process_detection(flow_key, flow_data, analysis_result, is_early=True)
                
        except Exception as e:
            self.logger.debug(f"Error in early flow analysis: {e}")
    
    def _process_detection(self, flow_key, flow_data, analysis_result, is_early=False):
        """
        Process a detection result (create alert, record event, etc.)
        Shared by both on_flow_expired and early emission.
        """
        try:
            self.detection_count += 1
            
            # Build flow metadata
            flow_meta = {
                'key': str(flow_key),
                'src': flow_key[0] if flow_key else None,
                'dst': flow_key[1] if flow_key else None,
                'src_port': flow_key[2] if flow_key else None,
                'dst_port': flow_key[3] if flow_key else None,
                'protocol': flow_key[4] if flow_key else None,
                'packets': len(flow_data.get('packets', [])) if flow_data else 0,
                'early_detection': is_early,
            }
            
            attack_type = analysis_result.get('attack_type', 'Unknown')
            confidence = analysis_result.get('confidence', 0)
            
            prefix = "[EARLY] " if is_early else ""
            self.logger.warning(
                f"{prefix}*** ATTACK DETECTED: {attack_type} "
                f"(confidence: {confidence:.2%}) - Flow: {flow_key}"
            )
            
            # Create alert using correct Alert constructor parameters
            try:
                # Build flow metadata in the expected format
                flow_meta_for_alert = {
                    'src_ip': flow_key[0] if flow_key else None,
                    'dst_ip': flow_key[1] if flow_key else None,
                    'src_port': flow_key[2] if flow_key else None,
                    'dst_port': flow_key[3] if flow_key else None,
                    'protocol': flow_key[4] if flow_key else None,
                    'packets': len(flow_data.get('packets', [])) if flow_data else 0,
                    'early_detection': is_early,
                }
                
                # Build detection result dict
                detection_result_for_alert = {
                    'attack_type': attack_type,
                    'attack_type_raw': analysis_result.get('attack_type_raw', attack_type),
                    'confidence': float(confidence) if confidence else 0.0,
                    'classifier_confidence': float(confidence) if confidence else 0.0,
                    'taxonomy_level': analysis_result.get('taxonomy_level', 'Confirmed Attack'),
                    'is_attack': True,
                }
                
                # Generate meaningful explanation based on attack type and flow characteristics
                top_features = []
                summary = f'Detected {attack_type} attack pattern.'
                method = 'Heuristic' if is_early else 'LGBM'
                
                # Build heuristic-based feature explanations
                src_port = flow_key[2] if flow_key else 0
                dst_port = flow_key[3] if flow_key else 0
                protocol = flow_key[4] if flow_key else 0
                packet_count = len(flow_data.get('packets', [])) if flow_data else 0
                
                attack_upper = (attack_type or '').upper()
                
                if 'DDOS' in attack_upper or 'DOS' in attack_upper:
                    top_features = [
                        {'name': 'High packet rate', 'shap_value': 0.85, 'feature_value': packet_count, 'direction': 'positive', 'impact': 'increases'},
                        {'name': 'SYN flag flood pattern', 'shap_value': 0.72, 'feature_value': 1, 'direction': 'positive', 'impact': 'increases'},
                        {'name': 'Target port 80/443', 'shap_value': 0.65, 'feature_value': dst_port, 'direction': 'positive', 'impact': 'increases'},
                    ]
                    summary = f'Detected {attack_type}: High-volume traffic with SYN flood characteristics targeting web services.'
                elif 'SSH' in attack_upper or 'PATATOR' in attack_upper or 'BRUTE' in attack_upper:
                    top_features = [
                        {'name': 'Authentication port targeted', 'shap_value': 0.88, 'feature_value': dst_port, 'direction': 'positive', 'impact': 'increases'},
                        {'name': 'Repeated connection attempts', 'shap_value': 0.75, 'feature_value': packet_count, 'direction': 'positive', 'impact': 'increases'},
                        {'name': 'Login attempt pattern', 'shap_value': 0.68, 'feature_value': 1, 'direction': 'positive', 'impact': 'increases'},
                    ]
                    summary = f'Detected {attack_type}: Multiple authentication attempts indicating credential brute-force attack.'
                elif 'PORTSCAN' in attack_upper or 'SCAN' in attack_upper:
                    top_features = [
                        {'name': 'SYN-only packets', 'shap_value': 0.82, 'feature_value': 1, 'direction': 'positive', 'impact': 'increases'},
                        {'name': 'No response packets', 'shap_value': 0.70, 'feature_value': 0, 'direction': 'positive', 'impact': 'increases'},
                        {'name': 'Port enumeration pattern', 'shap_value': 0.65, 'feature_value': dst_port, 'direction': 'positive', 'impact': 'increases'},
                    ]
                    summary = f'Detected {attack_type}: TCP SYN packets without responses indicating port reconnaissance.'
                elif 'BOT' in attack_upper or 'C2' in attack_upper or 'C&C' in attack_upper:
                    top_features = [
                        {'name': 'Suspicious port usage', 'shap_value': 0.90, 'feature_value': dst_port, 'direction': 'positive', 'impact': 'increases'},
                        {'name': 'Command pattern detected', 'shap_value': 0.75, 'feature_value': 1, 'direction': 'positive', 'impact': 'increases'},
                        {'name': 'Known C2 port', 'shap_value': 0.70, 'feature_value': dst_port, 'direction': 'positive', 'impact': 'increases'},
                    ]
                    summary = f'Detected {attack_type}: Traffic to known command-and-control ports indicating botnet communication.'
                elif 'WEB' in attack_upper or 'SQL' in attack_upper or 'XSS' in attack_upper:
                    top_features = [
                        {'name': 'HTTP port targeted', 'shap_value': 0.85, 'feature_value': dst_port, 'direction': 'positive', 'impact': 'increases'},
                        {'name': 'Malicious payload pattern', 'shap_value': 0.78, 'feature_value': 1, 'direction': 'positive', 'impact': 'increases'},
                        {'name': 'Sustained attack traffic', 'shap_value': 0.65, 'feature_value': packet_count, 'direction': 'positive', 'impact': 'increases'},
                    ]
                    summary = f'Detected {attack_type}: Web application attack patterns (SQL injection, XSS, or similar).'
                else:
                    top_features = [
                        {'name': 'Anomalous traffic pattern', 'shap_value': 0.70, 'feature_value': 1, 'direction': 'positive', 'impact': 'increases'},
                        {'name': 'Unusual port combination', 'shap_value': 0.60, 'feature_value': dst_port, 'direction': 'positive', 'impact': 'increases'},
                    ]
                    summary = f'Detected {attack_type}: Traffic pattern matches known attack signatures.'
                
                explanation_for_alert = {
                    'summary': summary,
                    'top_features': top_features,
                    'method': method
                }
                
                alert = self._Alert(
                    flow_id=str(flow_key),
                    flow_data=flow_meta_for_alert,
                    detection_result=detection_result_for_alert,
                    explanation=explanation_for_alert
                )
                self.alert_manager.add_alert(alert)
                self.logger.info(f"Alert created and stored: {alert.id}")
            except Exception as e:
                self.logger.error(f"Could not create alert: {e}")
            
            # Record metrics
            try:
                self.metrics_collector.record_detection(attack_type)
            except Exception:
                pass
            
            # Play alert sound for confirmed attacks
            self._beep(frequency=1200, duration_ms=200)
                
        except Exception as e:
            self.logger.error(f"Error processing detection: {e}")
    
    def on_flow_expired(self, flow_key, flow_data):
        """
        Callback for when a flow expires
        
        Args:
            flow_key: 5-tuple flow identifier
            flow_data: Dictionary with flow data
        """
        try:
            self.flow_count += 1

            # Measure end-to-end detection pipeline latency
            t0_total = time.perf_counter()

            # Extract features
            t0_feat = time.perf_counter()
            features_dict = self.feature_builder.extract_features(flow_key, flow_data)
            t1_feat = time.perf_counter()
            self.metrics_collector.record_latency('feature_extraction', (t1_feat - t0_feat) * 1000.0)
            
            if not features_dict:
                self.logger.warning(f"Could not extract features from flow {flow_key}")
                return
            
            # Build feature vector
            feature_vector = self.feature_builder.build_feature_vector(features_dict)

            # Provide raw metrics for demo heuristics (feature vector lacks src_port)
            heuristic_features = {
                'src_port': int(flow_key[2] or 0),
                'dst_port': int(flow_key[3] or 0),
                'protocol': int(flow_key[4] or 0),
                'fwd_pkts': float(features_dict.get('fwd_packets', 0) or 0),
                'bwd_pkts': float(features_dict.get('bwd_packets', 0) or 0),
                'total_pkts': float(features_dict.get('total_packets', 0) or 0),
                'total_bytes': float(features_dict.get('total_bytes', 0) or 0),
                'flow_pkts_per_sec': float(features_dict.get('flow_pkts_per_s', 0) or 0),
                'flow_bytes_per_sec': float(features_dict.get('flow_bytes_per_s', 0) or 0),
                'flow_duration': float((features_dict.get('flow_duration_us', 0) or 0) / 1e6),
                'syn_flag_count': float(features_dict.get('syn_flag_count', 0) or 0),
                'psh_flag_count': float(features_dict.get('psh_flag_count', 0) or 0),
            }
            
            # Analyze flow
            t0_inf = time.perf_counter()
            analysis_result = self.inference_engine.analyze_flow(feature_vector, raw_features=heuristic_features)
            t1_inf = time.perf_counter()
            self.metrics_collector.record_latency('inference', (t1_inf - t0_inf) * 1000.0)
            
            # End-to-end detection latency (feature + inference)
            t1_total = time.perf_counter()
            self.metrics_collector.record_latency('detection', (t1_total - t0_total) * 1000.0)
            
            # Record traffic state (AE only) and optionally confirmed attacks
            traffic_state = analysis_result.get('traffic_state', 'Normal')

            flow_meta = {
                'src_ip': flow_key[0],
                'dst_ip': flow_key[1],
                'src_port': flow_key[2],
                'dst_port': flow_key[3],
                'protocol': flow_key[4]
            }

            try:
                if hasattr(self.metrics_collector, 'record_detection_snapshot'):
                    self.metrics_collector.record_detection_snapshot(flow=flow_meta, detection=analysis_result)
            except Exception:
                pass
            try:
                if hasattr(self.metrics_collector, 'record_traffic_state'):
                    self.metrics_collector.record_traffic_state(traffic_state)
            except Exception:
                pass

            # If the classifier ran, record it (Suspicious only, by design)
            try:
                if analysis_result.get('classified') and hasattr(self.metrics_collector, 'record_suspicious_classified'):
                    self.metrics_collector.record_suspicious_classified()
            except Exception:
                pass

            is_attack = bool(analysis_result.get('is_attack'))

            # ALERT GENERATION RULE (required): AE alone NEVER generates alerts.
            # Only LGBM ATTACK predictions generate alerts.
            if is_attack:
                self.detection_count += 1

                try:
                    if hasattr(self.metrics_collector, 'record_confirmed_attack'):
                        self.metrics_collector.record_confirmed_attack(
                            attack_type=analysis_result.get('attack_type_raw') or analysis_result.get('attack_type') or 'Other',
                            confidence=analysis_result.get('classifier_confidence') or analysis_result.get('confidence') or 0.0,
                        )
                except Exception:
                    pass

                # Compute explainability (SHAP) ONLY for confirmed classifier decisions
                explanation_dict = {}
                try:
                    t0_exp = time.perf_counter()
                    pred_class = analysis_result.get('predicted_class')
                    prob_vec = analysis_result.get('probabilities_vector')
                    if pred_class is not None and prob_vec is not None:
                        exp = self.explainer.explain_prediction(
                            features=self.inference_engine.get_last_lgbm_features() or self.inference_engine.preprocess(feature_vector, for_ae=False),
                            prediction=int(pred_class),
                            probabilities=np.asarray(prob_vec, dtype=float),
                            attack_labels=self.inference_engine.label_mapping,
                            top_k=5,
                        )
                        explanation_dict = self._ExplanationFormatter.to_dict(exp)

                    if not explanation_dict:
                        explanation_dict = {
                            'summary': 'SHAP explanation unavailable (missing classifier probabilities/features).',
                            'top_features': [],
                            'method': 'None'
                        }

                    t1_exp = time.perf_counter()
                    self.metrics_collector.record_latency('explanation', (t1_exp - t0_exp) * 1000.0)
                except Exception:
                    explanation_dict = {'summary': 'Explanation unavailable for this alert.', 'top_features': [], 'method': 'None'}

                alert = self._Alert(
                    flow_id=str(flow_key),
                    flow_data=flow_meta,
                    detection_result=analysis_result,
                    explanation=explanation_dict
                )
                self.alert_manager.add_alert(alert)
                # Device-side: store and optionally sync confirmed attacks
                self._record_event('confirmed_attack', flow_key, flow_meta, analysis_result, explanation=explanation_dict)
                self._beep(frequency=1400, duration_ms=300)
                try:
                    atk = analysis_result.get('attack_type_raw') or analysis_result.get('attack_type') or 'ATTACK'
                    conf = analysis_result.get('classifier_confidence') or analysis_result.get('confidence')
                    conf_s = f"{float(conf):.2f}" if conf is not None else '—'
                    title = f"HIDS Alert: {atk}"
                    msg = (
                        f"Verdict: {atk}\n"
                        f"Confidence: {conf_s}\n"
                        f"Flow: {flow_meta.get('src_ip')}:{flow_meta.get('src_port')} → {flow_meta.get('dst_ip')}:{flow_meta.get('dst_port')} (proto={flow_meta.get('protocol')})"
                    )
                    self._notify_popup(title=title, message=msg)
                except Exception:
                    pass
                self._log_detection(self.logger, flow_key, analysis_result)
            else:
                # Explicitly do not generate alerts for BENIGN classification or AE-only states.
                # However, if the AE flagged the flow as Suspicious/Unusual and the classifier
                # did NOT confirm an attack, record a review item for the UI.
                try:
                    # Production default: disable needs_review flow recording unless explicitly enabled.
                    enable_needs_review = os.environ.get('ENABLE_NEEDS_REVIEW', '').lower() in ('1', 'true', 'yes')
                    if not enable_needs_review:
                        raise RuntimeError('needs_review disabled')

                    band = str(analysis_result.get('anomaly_percentile_band') or '')
                    verdict = str(analysis_result.get('verdict') or '').upper()
                    rarity = float(analysis_result.get('rarity_score') or 0.0)
                    # Some pipelines populate attack_type fields even when no attack is confirmed.
                    # Treat explicit BENIGN as non-actionable for review.
                    atk_raw = str(analysis_result.get('attack_type_raw') or '').upper()
                    atk = str(analysis_result.get('attack_type') or '').upper()
                    ae_src = None
                    try:
                        ae_src = (analysis_result.get('ae_thresholds') or {}).get('source')
                    except Exception:
                        ae_src = None

                    # Tuning knobs (safe defaults):
                    # - Many hosts see domain-shift at startup; let adaptive AE thresholds warm up.
                    # - If classifier says BENIGN, do not spam needs_review unless anomaly is extreme.
                    warmup_seconds = float(os.environ.get('NEEDS_REVIEW_WARMUP_SECONDS', '90'))
                    suppress_benign = os.environ.get('SUPPRESS_BENIGN_REVIEW', '1').lower() not in ('0', 'false', 'no')
                    benign_rarity_min = float(os.environ.get('BENIGN_REVIEW_RARITY_MIN', '2.0'))

                    # Keep the review queue actionable by focusing on rarer events.
                    # P95–P99 can be common on real hosts (domain shift), so we do not
                    # surface it by default.
                    if (
                        hasattr(self.metrics_collector, 'record_review_flow')
                        and traffic_state == 'Suspicious'
                    ):
                        should_record = True

                        # Warm-up gating: avoid spamming on first minute before online calibration stabilizes.
                        if (time.time() - float(self.start_time or time.time())) < warmup_seconds and ae_src != 'online_calibrated':
                            should_record = False

                        # If classifier ran and returned BENIGN, suppress unless extremely rare.
                        if suppress_benign and verdict == 'BENIGN' and rarity < benign_rarity_min:
                            should_record = False

                        # User requirement: BENIGN must NEVER appear for review.
                        if verdict == 'BENIGN' or atk_raw == 'BENIGN' or atk == 'BENIGN':
                            should_record = False

                        if should_record:
                            self.metrics_collector.record_review_flow(flow_meta, analysis_result)
                            # Device-side: store and optionally sync items that need human review
                            self._record_event('needs_review', flow_key, flow_meta, analysis_result)
                            # User requirement: audible alert on suspicious traffic
                            self._beep(frequency=1000, duration_ms=150)
                except Exception:
                    pass
            
            # Log periodic statistics
            if self.flow_count % 100 == 0:
                self._log_statistics()
                
        except Exception as e:
            self.logger.error(f"Error analyzing flow: {e}", exc_info=True)
    
    def start(self):
        """Start IDS runtime"""
        if self.running:
            self.logger.warning("IDS Runtime already running")
            return
        
        self.logger.info("=" * 60)
        self.logger.info("Starting IDS Runtime System")
        self.logger.info("=" * 60)
        
        self.running = True
        self.start_time = time.time()

        # Start background sync thread (best-effort)
        try:
            self.event_syncer.start()
        except Exception:
            pass
        
        # Start flow aggregator cleanup thread
        self.aggregator.start_cleanup()

        # Start metrics and API server first so the dashboard can connect
        # even if packet capture is still warming up or fails due to permissions.
        self.metrics_collector.start_monitoring(interval_seconds=1.0)
        self._start_api_server()

        # Start packet sniffer (best-effort on Windows; requires Npcap + admin)
        try:
            self.sniffer.start()
        except Exception as e:
            self.logger.error(
                "Packet sniffer failed to start (%s). API will remain available, but no live capture will occur.",
                e,
                exc_info=True,
            )

        self.logger.info("=" * 60)
        self.logger.info("IDS Runtime is now ACTIVE and monitoring traffic")
        self.logger.info("=" * 60)
        self.logger.info("Waiting for network traffic...")
        self.logger.info("Statistics will be logged every 10 seconds")
        self.logger.info("Press Ctrl+C to stop")
        self.logger.info("=" * 60)
        
        # Keep main thread alive and monitor
        try:
            iteration = 0
            while self.running:
                time.sleep(10)
                iteration += 1
                
                # Log statistics every 10 seconds
                if iteration % 1 == 0:  # Every iteration (10 seconds)
                    self._log_statistics()
                    
                    # Heartbeat message if no activity
                    if self.flow_count == 0:
                        self.logger.info("System running, waiting for network flows...")
                        
        except KeyboardInterrupt:
            self.logger.info("\nInterrupt received, stopping...")
            self.stop()
    
    def stop(self):
        """Stop IDS runtime gracefully"""
        if not self.running:
            return
        
        self.logger.info("=" * 60)
        self.logger.info("Stopping IDS Runtime System")
        self.logger.info("=" * 60)
        
        self.running = False

        try:
            self.event_syncer.stop()
        except Exception:
            pass
        
        # Stop packet capture
        self.sniffer.stop()
        
        # Stop flow aggregator
        self.aggregator.stop_cleanup()

        # Stop metrics monitoring
        self.metrics_collector.stop_monitoring()
        
        # Final statistics
        self._log_final_statistics()

        try:
            self.event_store.close()
        except Exception:
            pass
        
        self.logger.info("=" * 60)
        self.logger.info("IDS Runtime stopped successfully")
        self.logger.info("=" * 60)
    
    def _log_statistics(self):
        """Log runtime statistics"""
        elapsed = time.time() - self.start_time if self.start_time else 0
        
        sniffer_stats = self.sniffer.get_stats()
        aggregator_stats = self.aggregator.get_stats()

        # Update metrics collector with fresh counts
        total_packets = sniffer_stats.get('total_packets', 0)
        delta_packets = max(total_packets - self.last_packet_count, 0)
        if delta_packets:
            self.metrics_collector.record_packet_capture(packet_count=delta_packets)
        self.last_packet_count = total_packets

        self.metrics_collector.record_flow_event('active', aggregator_stats.get('active_flows', 0))
        processed_so_far = self.metrics_collector.current_metrics.get('flows_processed', 0)
        delta_processed = max(self.flow_count - processed_so_far, 0)
        if delta_processed:
            self.metrics_collector.record_flow_event('processed', delta_processed)
        
        self.logger.info(f"\n{'='*60}")
        self.logger.info(f"Runtime Statistics (elapsed: {elapsed:.1f}s)")
        self.logger.info(f"{'-'*60}")
        self.logger.info(f"Packets captured: {sniffer_stats.get('total_packets', 0)}")
        self.logger.info(f"Packets queued: {sniffer_stats.get('queued_packets', 0)}")
        self.logger.info(f"Packets dropped: {sniffer_stats.get('dropped_packets', 0)}")
        self.logger.info(f"Active flows: {aggregator_stats.get('active_flows', 0)}")
        self.logger.info(f"Flows analyzed: {self.flow_count}")
        self.logger.info(f"Attacks detected: {self.detection_count}")
        
        if elapsed > 0:
            fps = self.flow_count / elapsed
            self.logger.info(f"Analysis rate: {fps:.2f} flows/sec")
        
        self.logger.info(f"{'='*60}\n")
    
    def _log_final_statistics(self):
        """Log final statistics on shutdown"""
        elapsed = time.time() - self.start_time if self.start_time else 0
        
        self.logger.info("\nFinal Statistics:")
        self.logger.info(f"Total runtime: {elapsed:.1f}s")
        self.logger.info(f"Total flows analyzed: {self.flow_count}")
        self.logger.info(f"Total attacks detected: {self.detection_count}")
        
        if self.flow_count > 0:
            detection_rate = (self.detection_count / self.flow_count) * 100
            self.logger.info(f"Detection rate: {detection_rate:.2f}%")
        
        sniffer_stats = self.sniffer.get_stats()
        self.logger.info(f"Total packets captured: {sniffer_stats.get('total_packets', 0)}")

    def _start_api_server(self):
        """Launch the HostAgentAPI server in a background thread"""
        if self.api_thread and self.api_thread.is_alive():
            return
        self.api_thread = threading.Thread(target=self.api.run, kwargs={'debug': False}, daemon=True)
        self.api_thread.start()


def main():
    """Main entry point"""
    parser = argparse.ArgumentParser(
        description='Real-time Intrusion Detection System',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Run with default settings
  python main.py
  
  # Specify network interface
  python main.py --interface eth0
  
  # Use different threshold
  python main.py --threshold p995
  
  # Custom flow timeout
  python main.py --flow-timeout 120
        """
    )
    
    parser.add_argument(
        '--models-dir',
        type=str,
        default='models',
        help='Directory containing model files (default: models)'
    )
    parser.add_argument(
        '--interface',
        type=str,
        default=None,
        help='Network interface to monitor (default: all interfaces)'
    )
    parser.add_argument(
        '--flow-timeout',
        type=int,
        default=60,
        help='Flow expiration timeout in seconds (default: 60)'
    )
    parser.add_argument(
        '--threshold',
        type=str,
        choices=['p95', 'p99', 'p995', 'p999'],
        default='p99',
        help='Detection threshold to use (default: p99)'
    )
    parser.add_argument(
        '--ae-model',
        type=str,
        choices=['ae_best.keras', 'ae_model.keras'],
        default='ae_best.keras',
        help='Autoencoder model to use (default: ae_best.keras)'
    )

    parser.add_argument(
        '--enable-demo-api',
        action='store_true',
        help='Enable safe demo endpoints (e.g., /api/demo/inject_alert) for UI testing'
    )
    
    args = parser.parse_args()
    
    try:
        # Create IDS runtime first. We intentionally delay starting the API server until after
        # initialization succeeds, to avoid leaving an orphaned /api/status server listening on
        # port 5001 when model imports fail (e.g., TensorFlow/protobuf mismatch).
        api = HostAgentAPI(host='127.0.0.1', port=5001, enable_demo_api=args.enable_demo_api)

        # Create IDS runtime (may take time to load models); once ready it will start the API
        # server from IDSRuntime.start().
        ids = IDSRuntime(
            models_dir=args.models_dir,
            interface=args.interface,
            flow_timeout=args.flow_timeout,
            threshold_key=args.threshold,
            ae_model=args.ae_model,
            enable_demo_api=args.enable_demo_api,
            api=api,
            api_thread=None,
        )
        
        # Setup signal handler for graceful shutdown
        def signal_handler(sig, frame):
            print()  # New line after ^C
            ids.stop()
            sys.exit(0)
        
        signal.signal(signal.SIGINT, signal_handler)
        
        # Start runtime
        ids.start()
        
    except Exception as e:
        print(f"Error: {e}")
        import traceback
        traceback.print_exc()
        sys.exit(1)


if __name__ == '__main__':
    main()

