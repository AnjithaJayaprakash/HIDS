"""
Debug what features are actually populated vs NaN
"""
import sys
import time
from pathlib import Path
import numpy as np

sys.path.append(str(Path(__file__).parent))

from realtime.feature_builder import FeatureBuilder
from utils.loader import ModelLoader

def debug_feature_population():
    models_dir = Path(__file__).parent / 'models'
    loader = ModelLoader(str(models_dir))
    components = loader.load_all()

    # Use correct feature order from preprocessor
    feature_builder = FeatureBuilder(
        feature_order=components['preprocessor_ae'].feature_cols
    )

    # Create synthetic flow
    flow_key = ('192.168.1.100', '8.8.8.8', 54321, 443, 6)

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
    print(f"Extracted {len(features_dict)} features")

    # Build feature vector
    feature_vector = feature_builder.build_feature_vector(features_dict)
    print(f"Feature vector shape: {feature_vector.shape}")

    # Check how many features are populated vs NaN
    populated_count = 0
    nan_count = 0

    for i, feature_name in enumerate(components['preprocessor_ae'].feature_cols):
        value = feature_vector[0, i]
        if not np.isnan(value):
            populated_count += 1
            if populated_count <= 10:  # Show first 10 populated
                print(f"Populated: {feature_name} = {value}")
        else:
            nan_count += 1

    print(f"\nSummary:")
    print(f"Total features: {len(components['preprocessor_ae'].feature_cols)}")
    print(f"Populated features: {populated_count}")
    print(f"NaN features: {nan_count}")
    print(".1f")

    # Show some key CICSO features that should be populated
    key_features = ['Dst Port', 'Protocol', 'Flow Duration', 'Tot Fwd Pkts', 'Tot Bwd Pkts']
    print(f"\nKey CICSO features:")
    for feature in key_features:
        if feature in features_dict:
            print(f"  {feature}: {features_dict[feature]}")
        else:
            print(f"  {feature}: MISSING from extraction")

if __name__ == '__main__':
    debug_feature_population()