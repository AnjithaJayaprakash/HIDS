"""
Debug feature extraction to understand the mismatch
"""
import sys
import time
from pathlib import Path
import numpy as np

sys.path.append(str(Path(__file__).parent))

from realtime.feature_builder import FeatureBuilder
from utils.logger import setup_logger

def debug_feature_extraction():
    """Debug what features are actually extracted vs expected"""
    logger = setup_logger()

    logger.info("="*60)
    logger.info("Feature Extraction Debug")
    logger.info("="*60)

    # Load feature builder
    models_dir = Path(__file__).parent / 'models'
    feature_order_path = models_dir / 'feature_order.txt'
    feature_builder = FeatureBuilder(feature_order_path=str(feature_order_path))

    # Create synthetic flow
    flow_key = ('192.168.1.100', '8.8.8.8', 54321, 443, 6)  # TCP flow

    packets = []
    base_time = time.time()

    for i in range(10):
        packets.append({
            'timestamp': base_time + i * 0.01,
            'size': np.random.randint(60, 1500),
            'direction': 'forward' if i % 3 != 0 else 'backward',
            'tcp_window': 65535 if i == 0 else 0
        })

    flow_data = {
        'packets': packets,
        'start_time': base_time,
        'last_update': base_time + 0.1,
        'fwd_packets': [p for p in packets if p['direction'] == 'forward'],
        'bwd_packets': [p for p in packets if p['direction'] == 'backward'],
        'init_fwd_win_bytes': 65535,
        'init_bwd_win_bytes': 32768
    }

    # Extract features
    features_dict = feature_builder.extract_features(flow_key, flow_data)
    logger.info(f"Extracted {len(features_dict)} features from flow")

    # Show some key features
    key_features = ['Dst Port', 'Protocol', 'Flow Duration', 'Tot Fwd Pkts', 'Tot Bwd Pkts']
    logger.info("Key CICSO features extracted:")
    for feature in key_features:
        if feature in features_dict:
            logger.info(f"  {feature}: {features_dict[feature]}")
        else:
            logger.info(f"  {feature}: MISSING")

    # Build feature vector
    feature_vector = feature_builder.build_feature_vector(features_dict)
    logger.info(f"Feature vector shape: {feature_vector.shape}")
    logger.info(f"Feature vector (first 10 values): {feature_vector[0][:10]}")

    # Check feature order
    logger.info(f"Feature order has {len(feature_builder.feature_order)} features:")
    for i, feature in enumerate(feature_builder.feature_order[:10]):
        logger.info(f"  {i}: {feature}")

    # Check how many CICSO features are actually extracted
    cisco_features = [
        'Dst Port', 'Protocol', 'Flow Duration', 'Tot Fwd Pkts', 'Tot Bwd Pkts',
        'TotLen Fwd Pkts', 'TotLen Bwd Pkts', 'Fwd Pkt Len Max', 'Fwd Pkt Len Min', 'Fwd Pkt Len Mean'
    ]

    extracted_cisco = [f for f in cisco_features if f in features_dict]
    logger.info(f"Extracted {len(extracted_cisco)}/{len(cisco_features)} key CICSO features: {extracted_cisco}")

if __name__ == '__main__':
    debug_feature_extraction()