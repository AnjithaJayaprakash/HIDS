"""
Test reconstruction errors to determine appropriate thresholds
"""
import sys
from pathlib import Path
import time
import numpy as np

sys.path.append(str(Path(__file__).parent))

from realtime.feature_builder import FeatureBuilder
from realtime.inference_engine import InferenceEngine
from utils.loader import ModelLoader

def test_reconstruction_errors():
    # Load components
    loader = ModelLoader('models')
    components = loader.load_all()

    # Create components
    fb = FeatureBuilder(feature_order=components['preprocessor_ae'].feature_cols)
    ie = InferenceEngine(
        ae_model=components['ae_model'],
        preprocessor_ae=components['preprocessor_ae'],
        thresholds=components['thresholds']
    )

    # Test multiple flows to get reconstruction error distribution
    errors = []
    print('Testing reconstruction errors for normal traffic:')

    for i in range(20):
        # Create varied normal traffic
        flow_key = ('192.168.1.100', f'8.8.8.{i%10}', 54321 + i, 443, 6)
        packets = []
        base_time = time.time()

        # Vary packet count and timing
        num_packets = np.random.randint(5, 20)
        for j in range(num_packets):
            packets.append({
                'timestamp': base_time + j * np.random.uniform(0.005, 0.02),
                'size': np.random.randint(60, 1500),
                'direction': 'forward' if np.random.random() > 0.4 else 'backward',
                'tcp_window': 65535 if j == 0 else np.random.randint(1000, 65535)
            })

        flow_data = {
            'packets': packets,
            'start_time': base_time,
            'last_update': base_time + np.random.uniform(0.05, 0.2),
            'fwd_packets': [p for p in packets if p['direction'] == 'forward'],
            'bwd_packets': [p for p in packets if p['direction'] == 'backward'],
            'init_fwd_win_bytes': 65535,
            'init_bwd_win_bytes': np.random.randint(1000, 32768)
        }

        # Extract and analyze
        features = fb.extract_features(flow_key, flow_data)
        feature_vector = fb.build_feature_vector(features)

        traffic_state, recon_error, thresholds, band, rarity = ie.detect_anomaly(feature_vector)
        errors.append(recon_error)

        if i < 5:  # Show first 5
            print(f'  Flow {i+1}: Error={recon_error:.4f}, State={traffic_state}')

    # Calculate statistics
    errors = np.array(errors)
    p95 = np.percentile(errors, 95)
    p99 = np.percentile(errors, 99)
    p995 = np.percentile(errors, 99.5)

    print(f'\nReconstruction error statistics for normal traffic:')
    print(f'  Mean: {np.mean(errors):.4f}')
    print(f'  Std: {np.std(errors):.4f}')
    print(f'  Min: {np.min(errors):.4f}')
    print(f'  Max: {np.max(errors):.4f}')
    print(f'  P95: {p95:.4f}')
    print(f'  P99: {p99:.4f}')
    print(f'  P99.5: {p995:.4f}')

    print(f'\nCurrent thresholds: P95={thresholds["p95"]:.4f}, P99={thresholds["p99"]:.4f}, P99.5={thresholds["p995"]:.4f}')
    print(f'Suggested new thresholds: P95={p95:.4f}, P99={p99:.4f}, P99.5={p995:.4f}')

if __name__ == '__main__':
    test_reconstruction_errors()