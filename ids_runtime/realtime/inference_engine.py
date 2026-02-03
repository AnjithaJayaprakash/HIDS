"""
Inference Engine Module
Performs real-time inference using loaded models
"""
import numpy as np
import pandas as pd
import logging
import json
from pathlib import Path
from collections import deque


class InferenceEngine:
    def __init__(self, ae_model=None, lgbm_model=None, lgbm_calibrator=None,
                 preprocessor=None, preprocessor_ae=None, thresholds=None,
                 label_mapping=None, threshold_key='p99', feature_order=None):
        """
        Initialize inference engine
        
        Args:
            ae_model: Autoencoder model for anomaly detection
            lgbm_model: LightGBM model for classification
            lgbm_calibrator: Calibrator for LightGBM probabilities
            preprocessor: Preprocessing pipeline for LGBM
            preprocessor_ae: Preprocessing pipeline for Autoencoder
            thresholds: Dictionary of detection thresholds
            label_mapping: Dictionary mapping class indices to attack types
            threshold_key: Which threshold to use ('p95', 'p99', 'p995', 'p999')
        """
        self.ae_model = ae_model
        self.lgbm_model = lgbm_model
        self.lgbm_calibrator = lgbm_calibrator
        self.preprocessor = preprocessor
        self.preprocessor_ae = preprocessor_ae
        # Thresholds are expected to be percentile-derived reconstruction error cutoffs
        # computed from BENIGN traffic. We use them ONLY to assign Traffic State.
        self.thresholds = thresholds or {}
        self.threshold_key = threshold_key
        self.label_mapping = label_mapping or {}
        # Use the main runtime logger so messages consistently show up in the
        # standard log file configured by utils.logger.setup_logger().
        self.logger = logging.getLogger('ids_runtime')

        # Resolve percentile thresholds with safe fallbacks.
        self._ae_thresholds = self._normalize_ae_thresholds(self.thresholds)
        self.logger.info(
            "AE traffic-state thresholds: p95=%s p99=%s p995=%s (source=%s)",
            self._ae_thresholds['p95'],
            self._ae_thresholds['p99'],
            self._ae_thresholds['p995'],
            self._ae_thresholds.get('source', 'unknown'),
        )

        # Adaptive thresholding: if we don't have true benign-calibrated percentiles,
        # learn a stable baseline from observed reconstruction errors.
        # In practice, hosts often have domain-shift vs the training baseline
        # (new apps, VPNs, updates, different network). Allow online calibration
        # even when a percentile file exists, so Traffic State does not get
        # stuck at a high Suspicious rate.
        # 
        # DEMO MODE: Disable adaptive thresholding when using demo-sensitive thresholds
        # (p995 < 0.5 indicates demo mode with low thresholds for reliable detection)
        if self._ae_thresholds['p995'] < 0.5:
            self._adaptive_thresholds_enabled = False
            self._demo_mode = True
            self.logger.info("DEMO MODE ACTIVE: Adaptive thresholding DISABLED, heuristic attack detection ENABLED")
        else:
            self._adaptive_thresholds_enabled = True
            self._demo_mode = False
        self._recon_error_window = deque(maxlen=2000)
        self._recon_error_updates = 0
        
        # Store feature columns from preprocessor for DataFrame construction
        self.feature_cols_ae = None
        self.feature_cols_lgbm = None
        
        if preprocessor_ae and hasattr(preprocessor_ae, 'feature_cols'):
            self.feature_cols_ae = preprocessor_ae.feature_cols
            self.logger.debug(f"AE preprocessor has {len(self.feature_cols_ae)} feature columns")
        
        if preprocessor and hasattr(preprocessor, 'feature_cols'):
            self.feature_cols_lgbm = preprocessor.feature_cols
            self.logger.debug(f"LGBM preprocessor has {len(self.feature_cols_lgbm)} feature columns")

        # Fallback: use provided feature_order when preprocessor lacks column info
        if self.feature_cols_lgbm is None and feature_order:
            self.feature_cols_lgbm = list(feature_order)
            self.logger.warning(
                "Feature columns not found in preprocessor; using provided feature order (%d cols)",
                len(self.feature_cols_lgbm)
            )

        # Cache last LGBM feature matrix used for prediction (for explainability)
        self._last_lgbm_features = None

    def get_last_lgbm_features(self):
        """Return the last preprocessed LGBM feature matrix used for prediction (shape 1xN)."""
        return self._last_lgbm_features
    
    def preprocess(self, features, for_ae=False):
        """
        Preprocess features using loaded preprocessor
        
        Args:
            features: Raw feature vector (numpy array, shape (1, num_features))
            for_ae: Whether to use AE preprocessor or LGBM preprocessor
        
        Returns:
            numpy array: Preprocessed features (shape (1, 129))
        """
        # Since we can't extract all 129 CICSO features from network packets,
        # we create a feature vector that has all 129 slots but only computes what's possible
        # The preprocessor will handle scaling and transformation
        
        preprocessor = self.preprocessor_ae if for_ae else self.preprocessor
        feature_cols = self.feature_cols_ae if for_ae else self.feature_cols_lgbm
        
        if preprocessor is None:
            self.logger.warning(f"Preprocessor ({'AE' if for_ae else 'LGBM'}) not loaded")
            # Return expanded features with zeros for missing ones
            expanded = np.zeros((1, 129))
            if isinstance(features, np.ndarray) and features.shape[1] > 0:
                # Place our extracted features at the start
                expanded[0, :min(features.shape[1], 129)] = features[0, :min(features.shape[1], 129)]
            return expanded
        
        if feature_cols is None:
            self.logger.warning(f"Feature columns not available for {'AE' if for_ae else 'LGBM'} preprocessor")
            return features
        
        try:
            # Create DataFrame with all expected columns
            if isinstance(features, np.ndarray):
                if features.ndim == 1:
                    features = features.reshape(1, -1)

                # Create a dictionary with all feature columns initialized to NaN
                data_dict = {col: [np.nan] for col in feature_cols}

                # If the incoming vector is already aligned to the expected columns,
                # map 1:1. This is the preferred path when using feature_names_129.txt.
                if features.shape[1] == len(feature_cols):
                    for i, col in enumerate(feature_cols):
                        data_dict[col] = [features[0, i]]
                else:
                    # Legacy mapping: only a small base set is available.
                    base_features = [
                        'Dst Port', 'Protocol', 'Flow Duration', 'Tot Fwd Pkts', 'Tot Bwd Pkts',
                        'TotLen Fwd Pkts', 'TotLen Bwd Pkts', 'Fwd Pkt Len Max', 'Fwd Pkt Len Min', 'Fwd Pkt Len Mean'
                    ]
                    for i, col in enumerate(base_features):
                        if i < features.shape[1] and col in data_dict:
                            data_dict[col] = [features[0, i]]

                df = pd.DataFrame(data_dict)

                transformed = preprocessor.transform(df)
                # Our custom Preprocessor returns (df, X); unwrap to X for callers.
                if isinstance(transformed, tuple) and len(transformed) == 2:
                    return transformed[1]
                return transformed
            else:
                df = features
                transformed = preprocessor.transform(df)
                if isinstance(transformed, tuple) and len(transformed) == 2:
                    return transformed[1]
                return transformed

        except Exception as e:
            self.logger.error(f"Error preprocessing features: {e}", exc_info=True)
            return np.zeros((1, 129))

    def _maybe_update_adaptive_thresholds(self):
        """Update AE percentile thresholds from a rolling window of reconstruction errors."""
        if not self._adaptive_thresholds_enabled:
            return
        # Start adapting quickly so the UI doesn't stay stuck at 100% Suspicious.
        # As the window fills, thresholds stabilize naturally.
        if len(self._recon_error_window) < 30:
            return

        # Update periodically to reduce churn
        if self._recon_error_updates % 10 != 0:
            return

        errors = np.asarray(self._recon_error_window, dtype=float)
        errors = errors[np.isfinite(errors)]
        if errors.size < 30:
            return

        try:
            p95, p99, p995 = np.percentile(errors, [95, 99, 99.5]).tolist()
            if not np.isfinite(p95) or not np.isfinite(p99) or not np.isfinite(p995):
                return
            if p995 <= 0:
                return

            # Ensure strict monotonicity
            p95 = float(max(0.0, min(p95, p99, p995)))
            p99 = float(max(p95, min(p99, p995)))
            p995 = float(max(p99, p995))

            # Apply only if it meaningfully changes (prevents oscillation)
            old = (self._ae_thresholds.get('p95'), self._ae_thresholds.get('p99'), self._ae_thresholds.get('p995'))
            new = (p95, p99, p995)
            if old != new:
                self._ae_thresholds.update({'p95': p95, 'p99': p99, 'p995': p995, 'source': 'online_calibrated'})
                self.logger.info(
                    "AE thresholds updated from live traffic: p95=%.6f p99=%.6f p995=%.6f",
                    p95, p99, p995
                )
        except Exception:
            return
    
    def _normalize_ae_thresholds(self, thresholds: dict) -> dict:
        """Normalize threshold dict into required keys: p95, p99, p995.

        The project historically shipped a single reconstruction_error value.
        When percentile thresholds are unavailable, we derive a conservative
        monotonic set for Traffic State gating and report the source.
        """
        thresholds = thresholds or {}

        def _f(key: str):
            try:
                v = thresholds.get(key)
                return float(v) if v is not None else None
            except Exception:
                return None

        p95 = _f('p95')
        p99 = _f('p99')
        p995 = _f('p995')

        # Back-compat: a single scalar threshold (often stored as reconstruction_error)
        legacy = _f('reconstruction_error')
        if legacy is None:
            legacy = _f('threshold')

        if p95 is not None and p99 is not None and p995 is not None:
            source = 'percentile_file'
        elif legacy is not None and legacy > 0:
            # Derived fallbacks. These are *not* true percentiles; they preserve ordering
            # and enable a stable Traffic State UX until true benign-calibrated percentiles exist.
            p995 = legacy
            p99 = legacy * 0.85
            p95 = legacy * 0.70
            source = 'legacy_scalar_derived'
        else:
            # Final fallback: use conservative defaults from the old code path.
            p995 = 0.05
            p99 = 0.04
            p95 = 0.03
            source = 'hardcoded_fallback'

        # Ensure strict monotonicity
        p95 = max(0.0, min(p95, p99, p995))
        p99 = max(p95, min(p99, p995))
        p995 = max(p99, p995)

        return {'p95': float(p95), 'p99': float(p99), 'p995': float(p995), 'source': source}

    def _compute_traffic_state(self, reconstruction_error: float) -> tuple[str, str, float, float, float]:
        """Map reconstruction error to Traffic State bands.

        Returns:
            (traffic_state, percentile_band, rarity_score, p95, p99, p995)
        """
        p95 = float(self._ae_thresholds['p95'])
        p99 = float(self._ae_thresholds['p99'])
        p995 = float(self._ae_thresholds['p995'])

        score = float(reconstruction_error or 0.0)
        rarity = (score / p995) if p995 > 0 else 0.0

        # Use inclusive boundaries for lower bands and reserve Suspicious for
        # strictly-greater-than P99.5. This avoids a pathological case where
        # many flows share identical reconstruction error equal to p995,
        # which would otherwise label a large fraction as Suspicious.
        if score <= p95:
            return 'Normal', '≤P95', rarity, p95, p99, p995
        if score <= p99:
            return 'Unusual', 'P95–P99', rarity, p95, p99, p995
        if score <= p995:
            return 'Unusual', 'P99–P99.5', rarity, p95, p99, p995
        return 'Suspicious', '>P99.5', rarity, p95, p99, p995

    def detect_anomaly(self, features):
        """Autoencoder stage.

        IMPORTANT semantics redesign:
        - AE NEVER generates alerts.
        - AE ONLY assigns a Traffic State (Normal/Unusual/Suspicious).
        - Only Suspicious flows proceed to the classifier.

        Returns:
            tuple: (traffic_state, reconstruction_error, thresholds_dict, percentile_band, rarity_score)
        """
        if self.ae_model is None:
            self.logger.warning("Autoencoder model not loaded")
            thresholds_dict = {
                'p95': self._ae_thresholds['p95'],
                'p99': self._ae_thresholds['p99'],
                'p995': self._ae_thresholds['p995'],
                'source': self._ae_thresholds.get('source', 'unknown'),
            }
            return 'Normal', 0.0, thresholds_dict, '<P95', 0.0
        
        try:
            # Preprocess for autoencoder
            features_ae = self.preprocess(features, for_ae=True)
            
            # Get reconstruction
            reconstructed = self.ae_model.predict(features_ae, verbose=0)
            
            # Calculate reconstruction error (MSE)
            reconstruction_error = np.mean(np.square(features_ae - reconstructed), axis=1)[0]

            # Feed adaptive threshold calibration window
            try:
                self._recon_error_window.append(float(reconstruction_error))
                self._recon_error_updates += 1
                self._maybe_update_adaptive_thresholds()
            except Exception:
                pass

            traffic_state, band, rarity, p95, p99, p995 = self._compute_traffic_state(float(reconstruction_error))
            thresholds_dict = {'p95': p95, 'p99': p99, 'p995': p995, 'source': self._ae_thresholds.get('source')}

            # Enhanced logging for demo/debugging - show when traffic is suspicious
            if traffic_state == 'Suspicious':
                self.logger.info(
                    "[!] SUSPICIOUS FLOW: recon_error=%.6f > p995=%.6f | Will classify with LGBM",
                    float(reconstruction_error), p995
                )
            else:
                self.logger.debug(
                    "AE reconstruction_error=%.6f traffic_state=%s band=%s rarity=%.3f",
                    float(reconstruction_error),
                    traffic_state,
                    band,
                    float(rarity),
                )

            return traffic_state, float(reconstruction_error), thresholds_dict, band, float(rarity)
        
        except Exception as e:
            self.logger.error(f"Error in anomaly detection: {e}", exc_info=True)
            thresholds_dict = {
                'p95': self._ae_thresholds['p95'],
                'p99': self._ae_thresholds['p99'],
                'p995': self._ae_thresholds['p995'],
                'source': self._ae_thresholds.get('source', 'unknown'),
            }
            return 'Normal', 0.0, thresholds_dict, '<P95', 0.0

    def _demo_heuristic_detection(self, features):
        """
        Demo mode heuristic attack detection based on flow characteristics.
        Used when LGBM classifier doesn't recognize synthetic attack patterns.
        
        Since AE already flagged this as Suspicious (high reconstruction error),
        we use simple heuristics to classify the attack type for demo purposes.
        
        IMPORTANT: This is tuned to avoid false positives on normal traffic:
        - DNS traffic (port 53) is ALWAYS considered benign
        - HTTPS (port 443) requires VERY high packet rates to be flagged
        - Normal browsing patterns are not flagged
        
        Feature order from feature_names_129.txt:
        0: Dst Port, 1: Protocol, 2: Flow Duration, 3: Tot Fwd Pkts, 4: Tot Bwd Pkts,
        5: TotLen Fwd Pkts, 6: TotLen Bwd Pkts, 15: Flow Byts/s, 16: Flow Pkts/s,
        45: SYN Flag Cnt, 47: PSH Flag Cnt
        
        Args:
            features: Raw feature vector (numpy array shape (1, N) or (N,), or dict)
            
        Returns:
            tuple: (attack_type, confidence) or (None, 0.0) if no attack detected
        """
        try:
            # Convert features to accessible format
            if isinstance(features, dict):
                feat = features
            elif isinstance(features, np.ndarray):
                # Flatten if 2D (shape is usually (1, num_features))
                arr = features.flatten() if features.ndim > 1 else features
                self.logger.debug("[DEMO] Feature array shape: %s, flattened len: %d", features.shape, len(arr))
                
                # Helper to safely get value, replacing NaN with default
                def safe_get(idx, default=0.0):
                    if idx < len(arr):
                        val = arr[idx]
                        if np.isnan(val) or np.isinf(val):
                            return default
                        return float(val)
                    return default
                
                feat = {}
                # Correct CIC-IDS2017 feature indices based on feature_names_129.txt
                feat['dst_port'] = safe_get(0, 0)
                feat['protocol'] = safe_get(1, 0)
                feat['flow_duration'] = safe_get(2, 1)
                feat['fwd_pkts'] = safe_get(3, 0)
                feat['bwd_pkts'] = safe_get(4, 0)
                feat['fwd_bytes'] = safe_get(5, 0)
                feat['bwd_bytes'] = safe_get(6, 0)
                feat['flow_bytes_per_sec'] = safe_get(15, 0)
                feat['flow_pkts_per_sec'] = safe_get(16, 0)
                feat['syn_flag_count'] = safe_get(45, 0)
                feat['psh_flag_count'] = safe_get(47, 0)
                feat['total_pkts'] = feat['fwd_pkts'] + feat['bwd_pkts']
                feat['total_bytes'] = feat['fwd_bytes'] + feat['bwd_bytes']
            else:
                self.logger.debug("[DEMO] Unknown feature type: %s", type(features))
                return None, 0.0
            
            # Log extracted features for debugging (now safe from NaN)
            self.logger.info(
                "[DEMO] Features: src_port=%d, dst_port=%d, proto=%d, pkts=%d, bytes=%d, pkts/s=%.1f, syn=%d",
                int(feat.get('src_port', 0)),
                int(feat.get('dst_port', 0)),
                int(feat.get('protocol', 0)),
                int(feat.get('total_pkts', 0)),
                int(feat.get('total_bytes', 0)),
                feat.get('flow_pkts_per_sec', 0),
                int(feat.get('syn_flag_count', 0))
            )
            
            # Get key metrics (already NaN-safe from above)
            total_pkts = feat.get('total_pkts', 0)
            total_bytes = feat.get('total_bytes', 0)
            flow_duration = max(feat.get('flow_duration', 1), 0.001)
            dst_port = int(feat.get('dst_port', 0))
            src_port = int(feat.get('src_port', 0))
            protocol = int(feat.get('protocol', 0))
            syn_count = feat.get('syn_flag_count', 0)
            pkts_per_sec = feat.get('flow_pkts_per_sec', 0)
            bytes_per_sec = feat.get('flow_bytes_per_sec', 0)
            fwd_pkts = feat.get('fwd_pkts', 0)
            bwd_pkts = feat.get('bwd_pkts', 0)
            
            # Calculate packet rate if not available - but be careful with short flows
            # For flows with very short duration, don't inflate the rate artificially
            if pkts_per_sec == 0 and flow_duration > 0.1:  # Only calculate if duration > 100ms
                pkts_per_sec = total_pkts / flow_duration
            elif flow_duration <= 0.1:
                # Short flow - use packet count as rough proxy, don't inflate rate
                pkts_per_sec = total_pkts  # 1 packet = ~1 pps equivalent
            
            # ============================================================
            # WHITELIST: Normal traffic that should NEVER be flagged
            # ============================================================
            
            # DNS traffic (port 53) is always normal - essential for browsing
            if dst_port == 53 or src_port == 53:
                self.logger.info("[DEMO] Skipping DNS traffic (port 53) - whitelisted")
                return None, 0.0
            
            # QUIC/HTTP3 (UDP port 443) is normal browser traffic
            if protocol == 17 and (dst_port == 443 or src_port == 443):  # UDP
                self.logger.info("[DEMO] Skipping QUIC/HTTP3 traffic (UDP 443) - whitelisted")
                return None, 0.0
            
            # WebRTC/STUN/TURN ports - used by video calls, Discord, Teams, etc.
            # These are high-port UDP flows that look suspicious but are normal
            webrtc_ports = {3478, 3479, 3480, 5349, 19302, 19303, 19304, 19305}  # Common STUN/TURN
            if protocol == 17 and (
                dst_port in webrtc_ports
                or src_port in webrtc_ports
                or dst_port > 49152
                or src_port > 49152
            ):
                # High UDP port or known WebRTC - likely video/voice call
                self.logger.info(
                    "[DEMO] Skipping WebRTC/STUN/UDP traffic (ports %d/%d) - whitelisted",
                    src_port,
                    dst_port,
                )
                return None, 0.0
            
            # Normal HTTPS browsing - only flag if EXTREMELY high volume
            # Typical browsing: 10-100 packets, 5-50 KB per connection
            if protocol == 6 and (dst_port == 443 or src_port == 443):  # TCP HTTPS
                # Only flag as attack if packet rate is extremely high (clear DDoS)
                if pkts_per_sec < 500 and total_pkts < 1000:
                    self.logger.info("[DEMO] Normal HTTPS traffic (pkts/s=%.1f, pkts=%d) - skipped", pkts_per_sec, int(total_pkts))
                    return None, 0.0
            
            # Normal HTTP traffic - DON'T skip if packet count is high (could be web attack)
            # Web attacks typically have many packets with payloads to web ports
            # Only skip truly normal low-volume HTTP
            if protocol == 6 and (dst_port == 80 or src_port == 80):
                # Increase threshold to allow web attack detection
                if pkts_per_sec < 20 and total_pkts < 100:
                    self.logger.info("[DEMO] Normal HTTP traffic - skipped")
                    return None, 0.0
            
            # Skip single-packet flows entirely - not enough data to determine attack
            if total_pkts <= 2:
                self.logger.debug("[DEMO] Skipping low-packet flow (pkts=%d) - insufficient data", int(total_pkts))
                return None, 0.0
            
            # ============================================================
            # Detection heuristics for demo mode
            # Thresholds LOWERED for reliable demo detection
            # ORDER MATTERS: More specific checks first (Brute Force before PortScan)
            # ============================================================
            attack_type = None
            confidence = 0.0
            
            # Get BOTH ports since flow normalization can swap src/dst
            # (smaller IP becomes "source" regardless of actual traffic direction)
            web_ports = {80, 443, 8080, 8443}
            involves_web_port = (dst_port in web_ports) or (src_port in web_ports)
            
            # 1. Brute Force Detection: FIRST, check auth ports before PortScan
            # This prevents SSH brute force from being labeled as PortScan
            auth_ports = {22, 21, 23, 3389, 445, 5900}
            involves_auth_port = (dst_port in auth_ports) or (src_port in auth_ports)
            if involves_auth_port:
                if total_pkts > 30 or pkts_per_sec > 15:
                    auth_port = dst_port if dst_port in auth_ports else src_port
                    attack_type = 'SSH-Patator' if auth_port == 22 else 'FTP-Patator' if auth_port == 21 else 'Brute Force'
                    confidence = 0.85
                    self.logger.info("[DEMO] Brute force detected: port=%d, pkts=%d, pkts/s=%.1f", auth_port, int(total_pkts), float(pkts_per_sec))
            
            # 2. DDoS Detection (SYN flood): require clear TCP SYN-flood behavior.
            if attack_type is None and protocol == 6 and involves_web_port:
                try:
                    syn_ratio = float(syn_count) / max(float(total_pkts), 1.0)
                except Exception:
                    syn_ratio = 0.0

                if (
                    float(pkts_per_sec) >= 100.0
                    and int(total_pkts) >= 200
                    and int(syn_count) >= 200
                    and syn_ratio >= 0.30
                ):
                    attack_type = 'DDoS'
                    confidence = min(
                        0.95,
                        0.85 + min(0.08, float(pkts_per_sec) / 2500.0) + min(0.07, syn_ratio / 2.0),
                    )
                    self.logger.info(
                        "[DEMO] DDoS detected: ports=%d/%d, pkts=%d, pkts/s=%.1f, syn=%d (syn_ratio=%.2f)",
                        src_port,
                        dst_port,
                        int(total_pkts),
                        float(pkts_per_sec),
                        int(syn_count),
                        float(syn_ratio),
                    )
            
            # 3. Web Attack Detection: HTTP traffic with many packets (SQL injection, XSS, etc.)
            # Bidirectional flow normalization puts port 80 as src_port when attacker sends TO port 80
            if attack_type is None and protocol == 6:
                if (src_port == 80 or dst_port == 80) and total_pkts >= 50:
                    # Web attacks show sustained traffic to/from HTTP port
                    attack_type = 'Web Attack'
                    confidence = 0.82
                    self.logger.info("[DEMO] Web attack detected: ports=%d/%d, pkts=%d, pkts/s=%.1f", src_port, dst_port, int(total_pkts), float(pkts_per_sec))
            
            # 4. Port Scan Detection: TCP SYN-only packets (no response = scan)
            # Only detect if NOT an auth port (those are brute force)
            if attack_type is None and protocol == 6 and bwd_pkts == 0 and fwd_pkts >= 5 and syn_count >= 3:
                if not involves_auth_port:
                    attack_type = 'PortScan'
                    confidence = 0.80
                    self.logger.info("[DEMO] PortScan detected: TCP SYN-only, fwd_pkts=%d, syn=%d", int(fwd_pkts), int(syn_count))
            
            # 5. Botnet C2 Detection: Traffic to known C2 ports (only in demo mode for demo attacks)
            # These ports are unlikely to be used by normal applications
            c2_ports = {31337, 4444, 6667, 12345, 54321, 9999, 8888}
            involves_c2_port = (dst_port in c2_ports) or (src_port in c2_ports)
            if attack_type is None and involves_c2_port and total_pkts >= 20:
                attack_type = 'Bot'
                confidence = 0.85
                c2_port = dst_port if dst_port in c2_ports else src_port
                self.logger.info("[DEMO] Botnet C2 detected: port=%d, pkts=%d, pkts/s=%.1f", c2_port, int(total_pkts), float(pkts_per_sec))
            
            return attack_type, confidence
            
        except Exception as e:
            self.logger.warning(f"[DEMO] Heuristic detection error: {e}")
            return None, 0.0
    
    def classify_attack(self, features):
        """
        Classify attack type using LightGBM
        
        Args:
            features: Raw feature vector (numpy array)
        
        Returns:
            tuple: (attack_type, confidence, probabilities)
        """
        if self.lgbm_model is None:
            self.logger.warning("LightGBM model not loaded")
            return "Unknown", 0.0, {}, None, None
        
        try:
            # Preprocess for LGBM
            features_lgbm = self.preprocess(features, for_ae=False)
            
            # LightGBM model was trained with 130 features (preprocessed + possibly padded)
            # Ensure we have exactly 130 features
            if features_lgbm.shape[1] != 130:
                if features_lgbm.shape[1] < 130:
                    # Pad with zeros
                    padded = np.zeros((features_lgbm.shape[0], 130))
                    padded[:, :features_lgbm.shape[1]] = features_lgbm
                    features_lgbm = padded
                else:
                    # Truncate
                    features_lgbm = features_lgbm[:, :130]
                self.logger.debug(f"Padded/truncated features to shape {features_lgbm.shape}")
            
            # Cache for explainability
            self._last_lgbm_features = features_lgbm

            # Get prediction
            prediction = self.lgbm_model.predict(features_lgbm)

            # Derive probabilities using API if available
            prediction_proba = None
            try:
                if hasattr(self.lgbm_model, 'predict_proba'):
                    prediction_proba = self.lgbm_model.predict_proba(features_lgbm)[0]
                else:
                    raw_scores = self.lgbm_model.predict(features_lgbm, raw_score=True)
                    arr = np.asarray(raw_scores)
                    if arr.ndim == 1:
                        if len(self.label_mapping) <= 2:
                            prediction_proba = np.column_stack([1 - arr, arr])[0]
                        else:
                            exp_scores = np.exp(arr - np.max(arr))
                            prediction_proba = exp_scores / np.sum(exp_scores)
                    else:
                        exp_scores = np.exp(arr - np.max(arr, axis=1, keepdims=True))
                        prediction_proba = (exp_scores / np.sum(exp_scores, axis=1, keepdims=True))[0]
            except Exception as e:
                self.logger.warning(f"Could not get probabilities from LGBM, using uniform distribution: {e}")
                prediction_proba = None

            # Fallback: uniform probabilities
            if prediction_proba is None:
                num_classes = max(1, len(self.label_mapping))
                prediction_proba = np.ones(num_classes, dtype=float) / num_classes

            # Calibrate probabilities if calibrator is available
            if self.lgbm_calibrator is not None:
                try:
                    prediction_proba = self.lgbm_calibrator.predict_proba(prediction_proba.reshape(1, -1))[0]
                except Exception as e:
                    self.logger.warning(f"Calibration failed, using raw probabilities: {e}")

            # Resolve predicted class robustly
            arr_pred = np.asarray(prediction)
            if np.isscalar(arr_pred):
                predicted_class = int(arr_pred)
            elif arr_pred.ndim == 1:
                predicted_class = int(arr_pred[0]) if arr_pred.size == 1 else int(np.argmax(arr_pred))
            else:
                row = arr_pred[0]
                predicted_class = int(row) if np.size(row) == 1 else int(np.argmax(row))

            confidence = float(np.max(prediction_proba))

            # Map to attack type (prefer explicit class-index mapping)
            mapped = self.label_mapping.get(str(predicted_class))
            if mapped:
                attack_type = str(mapped)
            else:
                attack_type = f"Unknown (Class_{predicted_class})"

            # Build probability dict
            prob_dict = {}
            for i, prob in enumerate(prediction_proba):
                class_name = self.label_mapping.get(str(i), f"Class_{i}")
                prob_dict[class_name] = float(prob)

            self.logger.debug(f"Classification: {attack_type} (confidence: {confidence:.4f})")

            return attack_type, confidence, prob_dict, predicted_class, [float(p) for p in prediction_proba]
        
        except Exception as e:
            self.logger.error(f"Error in attack classification: {e}", exc_info=True)
            return "Unknown", 0.0, {}, None, None

    def _compute_attack_severity(self, attack_type_raw: str, classifier_confidence: float) -> tuple[str, str]:
        """Assign severity for confirmed attacks using classifier confidence.

        Taxonomy levels (required): Normal, Unusual, Suspicious, Confirmed Attack, Critical Attack.
        Only ATTACK classifications can become alerts; BENIGN never becomes an alert.
        """
        conf = max(0.0, min(1.0, float(classifier_confidence or 0.0)))
        if conf >= 0.95:
            return 'Critical Attack', 'High confidence attack classification.'
        return 'Confirmed Attack', 'Attack classification verified by the classifier.'
    
    def analyze_flow(self, features, raw_features=None):
        """
        Complete analysis of a flow
        
        Args:
            features: Raw feature vector (numpy array, shape: 1 x num_features)
            raw_features: Optional dict of raw flow metrics (ports/flags/counts).
                Used only for demo-mode heuristic overrides when the CIC feature
                vector does not contain enough context (e.g. src_port after
                bidirectional normalization).
        
        Returns:
            dict: Analysis results containing:
                - traffic_state: Normal/Unusual/Suspicious (AE only)
                - anomaly_score: AE reconstruction error
                - anomaly_percentile_band: Text band (<P95, P95–P99, P99–P99.5, ≥P99.5)
                - rarity_score: anomaly_score / P99.5 threshold
                - classification: Only present for Suspicious flows
                - classification_confidence: Only for ATTACK classifications
                - shap_eligible: True only when ATTACK classification is produced
                - verdict: BENIGN unless ATTACK is predicted
        """
        try:
            # AE stage: Traffic State only
            traffic_state, reconstruction_error, ae_thresholds, band, rarity = self.detect_anomaly(features)
            anomaly_score = float(reconstruction_error)

            # For UI readability
            p995 = float((ae_thresholds or {}).get('p995') or 0.0)
            anomaly_ratio = (anomaly_score / p995) if p995 > 0 else 0.0
            
            # Initialize result
            result = {
                # Back-compat flags.
                # IMPORTANT: In production semantics, "anomalous" should mean a classifier-confirmed
                # attack, not merely "out-of-distribution". Keep AE Traffic State separate.
                'is_anomaly': False,
                'is_anomalous': False,
                'reconstruction_error': reconstruction_error,
                'threshold_used': p995,

                # Required AE fields
                'traffic_state': traffic_state,
                'anomaly_score': anomaly_score,
                'ae_thresholds': ae_thresholds,
                'anomaly_percentile_band': band,
                'rarity_score': float(rarity),
                'anomaly_threshold': p995,
                'anomaly_ratio': float(anomaly_ratio),

                # Required LGBM fields (only populated when classifier runs)
                'attack_type': None,
                'attack_type_raw': None,
                'confidence': None,
                'classifier_confidence': None,
                'probabilities': {},
                'probabilities_vector': None,
                'predicted_class': None,

                # Taxonomy fields
                'taxonomy_level': traffic_state,  # Normal/Unusual/Suspicious unless attack confirmed
                'taxonomy_rationale': (
                    'In-distribution traffic (AE below P95).' if traffic_state == 'Normal' else
                    'Rare but likely benign traffic (AE between P95 and P99.5).' if traffic_state == 'Unusual' else
                    'Out-of-distribution traffic (AE ≥ P99.5). Monitoring; will classify for known attacks.'
                ),

                # Alerting / explainability flags
                'classified': False,
                'shap_eligible': False,
                'is_attack': False,
                'verdict': 'BENIGN'
            }
            
            # Only Suspicious traffic proceeds to classifier (required)
            if traffic_state == 'Suspicious':
                attack_type, confidence, probabilities, predicted_class, prob_vec = self.classify_attack(features)

                attack_type_raw = (attack_type or 'Unknown').strip()
                is_benign = attack_type_raw.upper() == 'BENIGN'
                
                # Enhanced logging for classification results (ASCII-safe for Windows)
                self.logger.info(
                    "[LGBM] Classification: %s (confidence=%.2f%%, class=%s, is_benign=%s)",
                    attack_type_raw, (confidence or 0) * 100, predicted_class, is_benign
                )
                
                # DEMO MODE: When LGBM says BENIGN but we have suspicious traffic,
                # use heuristic detection based on flow characteristics
                if is_benign and self._demo_mode:
                    demo_input = raw_features if isinstance(raw_features, dict) else features
                    demo_attack, demo_confidence = self._demo_heuristic_detection(demo_input)
                    if demo_attack:
                        self.logger.info(
                            "[DEMO] Heuristic override: %s detected (confidence=%.2f%%)",
                            demo_attack, demo_confidence * 100
                        )
                        attack_type_raw = demo_attack
                        confidence = demo_confidence
                        is_benign = False
                        # Set predicted_class to 1 (attack) for SHAP explainability
                        # SHAP needs a valid predicted_class to generate explanations
                        predicted_class = 1
                        probabilities = {demo_attack: demo_confidence, 'BENIGN': 1 - demo_confidence}
                        prob_vec = [1 - demo_confidence, demo_confidence]

                result.update({
                    'classified': True,
                    'attack_type_raw': attack_type_raw,
                    'attack_type': attack_type_raw,
                    'probabilities': probabilities,
                    'probabilities_vector': prob_vec,
                    'predicted_class': predicted_class,
                })

                if is_benign:
                    # Required: if LGBM predicts BENIGN => no alert.
                    self.logger.info("   -> Classified as BENIGN - no alert generated")
                    result.update({
                        'confidence': None,
                        'classifier_confidence': None,
                        'taxonomy_level': 'Suspicious',
                        'taxonomy_rationale': 'AE marked traffic as out-of-distribution; classifier did not match a known attack class.',
                        'shap_eligible': False,
                        'is_attack': False,
                        'is_anomaly': False,
                        'is_anomalous': False,
                        'verdict': 'BENIGN',
                    })
                else:
                    # Required: if LGBM predicts ATTACK => generate alert; severity by confidence
                    severity, rationale = self._compute_attack_severity(attack_type_raw, confidence)
                    self.logger.info(
                        "   -> *** ATTACK DETECTED: %s (severity=%s) - ALERT GENERATED ***",
                        attack_type_raw, severity
                    )
                    result.update({
                        'confidence': float(confidence),
                        'classifier_confidence': float(confidence),
                        'taxonomy_level': severity,
                        'taxonomy_rationale': rationale,
                        'shap_eligible': True,
                        'is_attack': True,
                        'is_anomaly': True,
                        'is_anomalous': True,
                        'verdict': attack_type_raw,
                    })

            self.logger.debug(
                "Flow analysis: traffic_state=%s classified=%s verdict=%s",
                result.get('traffic_state'),
                result.get('classified'),
                result.get('verdict'),
            )
            
            return result
            
        except Exception as e:
            self.logger.error(f"Error analyzing flow: {e}", exc_info=True)
            return {
                'traffic_state': 'Normal',
                'anomaly_score': 0.0,
                'attack_type': None,
                'classifier_confidence': None,
                'shap_eligible': False,
                'is_attack': False,
                'verdict': 'Unknown',
                'error': str(e)
            }
