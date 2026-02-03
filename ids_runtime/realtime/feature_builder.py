"""
Feature Builder Module
Extracts features from network flows for model inference
"""
import numpy as np
import logging
from pathlib import Path
from datetime import datetime


class FeatureBuilder:
    def __init__(self, feature_order_path=None, feature_order=None):
        """
        Initialize feature builder
        
        Args:
            feature_order_path: Path to feature_order.txt file
            feature_order: List of feature names in expected order (overrides file)
        """
        self.logger = logging.getLogger(__name__)
        self.feature_order = feature_order
        
        # Load feature order from file if not provided directly
        if self.feature_order is None and feature_order_path:
            self.feature_order = self._load_feature_order(feature_order_path)
        
        if not self.feature_order:
            self.logger.warning("Feature order not loaded. Features will use default order.")
            self.feature_order = []
        else:
            self.logger.info(f"Loaded {len(self.feature_order)} features: {self.feature_order}")
    
    def _load_feature_order(self, feature_order_path):
        """
        Load feature order from file
        
        Args:
            feature_order_path: Path to feature_order.txt
        
        Returns:
            List of feature names in order
        """
        try:
            path = Path(feature_order_path)
            if not path.exists():
                self.logger.error(f"Feature order file not found: {feature_order_path}")
                return []
            
            features = []
            with open(path, 'r') as f:
                for line in f:
                    line = line.strip()
                    if line and not line.startswith('#'):
                        features.append(line)
            
            self.logger.info(f"Loaded {len(features)} features from {feature_order_path}")
            return features
        except Exception as e:
            self.logger.error(f"Error loading feature order: {e}")
            return []
    
    def extract_features(self, flow_key, flow_data):
        """
        Extract features from a network flow
        
        Args:
            flow_key: 5-tuple flow identifier (src_ip, dst_ip, src_port, dst_port, protocol)
            flow_data: Dictionary containing flow packets and metadata
        
        Returns:
            dict: Dictionary of extracted features
        """
        packets = flow_data.get('packets', [])
        
        if not packets:
            self.logger.debug(f"No packets found for flow {flow_key}")
            return self._get_empty_features()
        
        # Basic flow information
        src_ip, dst_ip, src_port, dst_port, protocol = flow_key
        
        # Separate forward and backward packets based on flow direction
        fwd_packets = []
        bwd_packets = []
        
        for pkt in packets:
            # Assuming packets have directional info; if not, default to forward
            direction = pkt.get('direction', 'forward')
            if direction == 'forward':
                fwd_packets.append(pkt)
            else:
                bwd_packets.append(pkt)
        
        if not fwd_packets:
            fwd_packets = packets
            bwd_packets = []
        
        # Packet counts
        num_fwd = len(fwd_packets)
        num_bwd = len(bwd_packets)
        total_packets = num_fwd + num_bwd
        
        # Byte counts
        fwd_bytes = sum(pkt.get('size', 0) for pkt in fwd_packets)
        bwd_bytes = sum(pkt.get('size', 0) for pkt in bwd_packets)
        total_bytes = fwd_bytes + bwd_bytes
        
        # Flow duration
        if len(packets) > 1:
            timestamps = [pkt.get('timestamp', 0) for pkt in packets]
            timestamps = [t for t in timestamps if t > 0]
            
            if len(timestamps) > 1:
                flow_duration_us = (timestamps[-1] - timestamps[0]) * 1e6  # Convert to microseconds
            else:
                flow_duration_us = 0
        else:
            flow_duration_us = 0
        
        # Flow rate calculations
        if flow_duration_us > 0:
            flow_bytes_per_s = (total_bytes / flow_duration_us) * 1e6  # bytes per second
            flow_pkts_per_s = (total_packets / flow_duration_us) * 1e6  # packets per second
        else:
            flow_bytes_per_s = 0
            flow_pkts_per_s = 0
        
        # Packet size statistics
        fwd_sizes = [pkt.get('size', 0) for pkt in fwd_packets]
        bwd_sizes = [pkt.get('size', 0) for pkt in bwd_packets]
        
        # Inter-arrival times (convert to microseconds to match CIC conventions)
        fwd_timestamps = [pkt.get('timestamp', 0) for pkt in fwd_packets]
        bwd_timestamps = [pkt.get('timestamp', 0) for pkt in bwd_packets]

        fwd_iat_us = (np.diff(fwd_timestamps) * 1e6) if len(fwd_timestamps) > 1 else np.array([0.0])
        bwd_iat_us = (np.diff(bwd_timestamps) * 1e6) if len(bwd_timestamps) > 1 else np.array([0.0])

        all_iat_us = np.concatenate([fwd_iat_us, bwd_iat_us]) if (fwd_iat_us.size + bwd_iat_us.size) > 0 else np.array([0.0])
        
        # TCP window sizes (default to 0 if not available)
        init_fwd_win = flow_data.get('init_fwd_win_bytes', 0)
        init_bwd_win = flow_data.get('init_bwd_win_bytes', 0)
        
        # Count TCP flags from all packets
        # TCP flag bits: FIN=0x01, SYN=0x02, RST=0x04, PSH=0x08, ACK=0x10, URG=0x20, ECE=0x40, CWR=0x80
        syn_count = 0
        fin_count = 0
        rst_count = 0
        psh_count = 0
        ack_count = 0
        urg_count = 0
        fwd_psh_flags = 0
        bwd_psh_flags = 0
        
        for pkt in packets:
            flags = pkt.get('flags', 0)
            if flags:
                if flags & 0x02:  # SYN
                    syn_count += 1
                if flags & 0x01:  # FIN
                    fin_count += 1
                if flags & 0x04:  # RST
                    rst_count += 1
                if flags & 0x08:  # PSH
                    psh_count += 1
                    direction = pkt.get('direction', 'forward')
                    if direction == 'forward':
                        fwd_psh_flags += 1
                    else:
                        bwd_psh_flags += 1
                if flags & 0x10:  # ACK
                    ack_count += 1
                if flags & 0x20:  # URG
                    urg_count += 1
        
        # Build feature dictionary.
        # IMPORTANT: we include CIC-style feature names so we align with feature_names_129.txt.
        # Unknown/uncomputable CIC features are intentionally omitted; build_feature_vector will fill NaN.
        features = {
            # Native/internal names (used by some preprocessors / schema)
            'flow_duration_us': flow_duration_us,
            'fwd_packets': num_fwd,
            'bwd_packets': num_bwd,
            'total_packets': total_packets,
            'fwd_bytes': fwd_bytes,
            'bwd_bytes': bwd_bytes,
            'total_bytes': total_bytes,
            'flow_bytes_per_s': flow_bytes_per_s,
            'flow_pkts_per_s': flow_pkts_per_s,
            'src_port': src_port,
            'dst_port': dst_port,
            'protocol': protocol,
            'init_fwd_win_bytes': init_fwd_win,
            'init_bwd_win_bytes': init_bwd_win,

            # CIC-style names (AE feature order)
            'Dst Port': float(dst_port),
            'Protocol': float(protocol),
            'Flow Duration': float(flow_duration_us),
            'Tot Fwd Pkts': float(num_fwd),
            'Tot Bwd Pkts': float(num_bwd),
            'TotLen Fwd Pkts': float(fwd_bytes),
            'TotLen Bwd Pkts': float(bwd_bytes),
            'Fwd Pkt Len Max': float(max(fwd_sizes)) if fwd_sizes else 0.0,
            'Fwd Pkt Len Min': float(min(fwd_sizes)) if fwd_sizes else 0.0,
            'Fwd Pkt Len Mean': float(np.mean(fwd_sizes)) if fwd_sizes else 0.0,
            'Fwd Pkt Len Std': float(np.std(fwd_sizes)) if fwd_sizes else 0.0,
            'Bwd Pkt Len Max': float(max(bwd_sizes)) if bwd_sizes else 0.0,
            'Bwd Pkt Len Min': float(min(bwd_sizes)) if bwd_sizes else 0.0,
            'Bwd Pkt Len Mean': float(np.mean(bwd_sizes)) if bwd_sizes else 0.0,
            'Bwd Pkt Len Std': float(np.std(bwd_sizes)) if bwd_sizes else 0.0,
            'Flow Byts/s': float(flow_bytes_per_s),
            'Flow Pkts/s': float(flow_pkts_per_s),
            'Flow IAT Mean': float(np.mean(all_iat_us)) if all_iat_us.size else 0.0,
            'Flow IAT Std': float(np.std(all_iat_us)) if all_iat_us.size else 0.0,
            'Flow IAT Max': float(np.max(all_iat_us)) if all_iat_us.size else 0.0,
            'Flow IAT Min': float(np.min(all_iat_us)) if all_iat_us.size else 0.0,
            'Fwd IAT Tot': float(np.sum(fwd_iat_us)) if fwd_iat_us.size else 0.0,
            'Fwd IAT Mean': float(np.mean(fwd_iat_us)) if fwd_iat_us.size else 0.0,
            'Fwd IAT Std': float(np.std(fwd_iat_us)) if fwd_iat_us.size else 0.0,
            'Fwd IAT Max': float(np.max(fwd_iat_us)) if fwd_iat_us.size else 0.0,
            'Fwd IAT Min': float(np.min(fwd_iat_us)) if fwd_iat_us.size else 0.0,
            'Bwd IAT Tot': float(np.sum(bwd_iat_us)) if bwd_iat_us.size else 0.0,
            'Bwd IAT Mean': float(np.mean(bwd_iat_us)) if bwd_iat_us.size else 0.0,
            'Bwd IAT Std': float(np.std(bwd_iat_us)) if bwd_iat_us.size else 0.0,
            'Bwd IAT Max': float(np.max(bwd_iat_us)) if bwd_iat_us.size else 0.0,
            'Bwd IAT Min': float(np.min(bwd_iat_us)) if bwd_iat_us.size else 0.0,
            'Init_Win_bytes_forward': float(init_fwd_win),
            'Init_Win_bytes_backward': float(init_bwd_win),
            
            # TCP Flag counts (extracted from packets)
            'syn_flag_count': float(syn_count),
            'fin_flag_count': float(fin_count),
            'rst_flag_count': float(rst_count),
            'psh_flag_count': float(psh_count),
            'ack_flag_count': float(ack_count),
            'urg_flag_count': float(urg_count),
            'fwd_psh_flags': float(fwd_psh_flags),
            'bwd_psh_flags': float(bwd_psh_flags),
            # CIC-style names for flags
            'SYN Flag Cnt': float(syn_count),
            'FIN Flag Cnt': float(fin_count),
            'RST Flag Cnt': float(rst_count),
            'PSH Flag Cnt': float(psh_count),
            'ACK Flag Cnt': float(ack_count),
            'URG Flag Cnt': float(urg_count),
            'Fwd PSH Flags': float(fwd_psh_flags),
            'Bwd PSH Flags': float(bwd_psh_flags),
        }
        
        return features
    
    def _get_empty_features(self):
        """Get a dictionary of features with default values"""
        nan = float('nan')
        return {
            'flow_duration_us': nan,
            'fwd_packets': nan,
            'bwd_packets': nan,
            'total_packets': nan,
            'fwd_bytes': nan,
            'bwd_bytes': nan,
            'total_bytes': nan,
            'flow_bytes_per_s': nan,
            'flow_pkts_per_s': nan,
            'src_port': nan,
            'dst_port': nan,
            'protocol': nan,
            'init_fwd_win_bytes': nan,
            'init_bwd_win_bytes': nan,

            # CIC base fields as NaN (let preprocessor impute)
            'Dst Port': nan,
            'Protocol': nan,
            'Flow Duration': nan,
            'Tot Fwd Pkts': nan,
            'Tot Bwd Pkts': nan,
            'TotLen Fwd Pkts': nan,
            'TotLen Bwd Pkts': nan,
            'Fwd Pkt Len Max': nan,
            'Fwd Pkt Len Min': nan,
            'Fwd Pkt Len Mean': nan,
            'Fwd Pkt Len Std': nan,
            'Bwd Pkt Len Max': nan,
            'Bwd Pkt Len Min': nan,
            'Bwd Pkt Len Mean': nan,
            'Bwd Pkt Len Std': nan,
            'Flow Byts/s': nan,
            'Flow Pkts/s': nan,
            'Flow IAT Mean': nan,
            'Flow IAT Std': nan,
            'Flow IAT Max': nan,
            'Flow IAT Min': nan,
            'Fwd IAT Tot': nan,
            'Fwd IAT Mean': nan,
            'Fwd IAT Std': nan,
            'Fwd IAT Max': nan,
            'Fwd IAT Min': nan,
            'Bwd IAT Tot': nan,
            'Bwd IAT Mean': nan,
            'Bwd IAT Std': nan,
            'Bwd IAT Max': nan,
            'Bwd IAT Min': nan,
            'Init_Win_bytes_forward': nan,
            'Init_Win_bytes_backward': nan,
        }
    
    def build_feature_vector(self, features):
        """
        Build ordered feature vector for model input
        
        Args:
            features: Dictionary of extracted features
        
        Returns:
            numpy array: Ordered feature vector (shape: 1 x num_features)
        """
        if not self.feature_order:
            self.logger.warning("Building feature vector with default order")
            return np.array(list(features.values())).reshape(1, -1)
        
        vector = []
        missing_features = []
        
        for feature_name in self.feature_order:
            if feature_name in features:
                vector.append(features[feature_name])
            else:
                # Prefer NaN for unknown/uncomputable features so downstream preprocessors
                # can impute/clamp sensibly (better than forcing 0).
                vector.append(np.nan)
                missing_features.append(feature_name)
        
        if missing_features:
            self.logger.debug(f"Missing features (using 0): {missing_features}")
        
        return np.array(vector).reshape(1, -1)
