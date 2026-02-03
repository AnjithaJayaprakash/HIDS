"""
Focused Autoencoder Testing Script
Tests the autoencoder model directly with various inputs
"""
import sys
import numpy as np
from pathlib import Path

sys.path.append(str(Path(__file__).parent))

from utils.loader import ModelLoader
from realtime.inference_engine import InferenceEngine
from utils.logger import setup_logger

def test_autoencoder_directly():
    """Test the autoencoder with different types of feature vectors"""
    logger = setup_logger()

    logger.info("="*60)
    logger.info("Autoencoder Direct Testing")
    logger.info("="*60)

    try:
        # Load models
        models_dir = Path(__file__).parent / 'models'
        loader = ModelLoader(str(models_dir))
        components = loader.load_all()

        if components['ae_model'] is None:
            logger.error("Failed to load autoencoder model")
            return False

        logger.info("Autoencoder model loaded successfully")

        # Initialize inference engine with just AE components
        inference_engine = InferenceEngine(
            ae_model=components['ae_model'],
            preprocessor_ae=components['preprocessor_ae'],
            thresholds=components['thresholds'],
            threshold_key='p99'
        )
        logger.info("Inference engine initialized for AE testing")

        # Test cases
        test_cases = [
            {
                'name': 'Normal HTTP-like traffic',
                'features': np.array([[443, 6, 1000, 5, 3, 5000, 2000, 1000, 800, 900]])  # Port 443, TCP, normal flow
            },
            {
                'name': 'Normal DNS traffic',
                'features': np.array([[53, 17, 500, 2, 2, 100, 100, 50, 50, 50]])  # Port 53, UDP, small packets
            },
            {
                'name': 'Suspicious high-volume traffic',
                'features': np.array([[80, 6, 10000, 50, 20, 50000, 10000, 1500, 1200, 1300]])  # High packet count
            },
            {
                'name': 'Very suspicious traffic',
                'features': np.array([[0, 6, 50000, 200, 100, 1000000, 500000, 10000, 8000, 9000]])  # Extreme values
            }
        ]

        logger.info("\n" + "="*60)
        logger.info("Testing Autoencoder with Different Traffic Patterns")
        logger.info("="*60)

        for i, test_case in enumerate(test_cases, 1):
            logger.info(f"\n--- Test Case {i}: {test_case['name']} ---")

            features = test_case['features']
            logger.info(f"Input features shape: {features.shape}")
            logger.info(f"Input features: {features[0]}")

            try:
                # Test anomaly detection directly
                traffic_state, reconstruction_error, thresholds, band, rarity = inference_engine.detect_anomaly(features)

                logger.info("Autoencoder Results:")
                logger.info(f"  - Traffic State: {traffic_state}")
                logger.info(f"  - Reconstruction Error: {reconstruction_error:.6f}")
                logger.info(f"  - Thresholds: P95={thresholds['p95']:.6f}, P99={thresholds['p99']:.6f}, P99.5={thresholds['p995']:.6f}")
                logger.info(f"  - Percentile Band: {band}")
                logger.info(f"  - Rarity Score: {rarity:.3f}")

                # Interpret results
                if traffic_state == 'Normal':
                    logger.info("  - Interpretation: Traffic appears normal (within expected range)")
                elif traffic_state == 'Unusual':
                    logger.info("  - Interpretation: Traffic is unusual but likely benign")
                elif traffic_state == 'Suspicious':
                    logger.info("  - Interpretation: Traffic is suspicious and would trigger classification")

            except Exception as e:
                logger.error(f"Error testing case {i}: {e}", exc_info=True)

        logger.info("\n" + "="*60)
        logger.info("Autoencoder testing completed")
        logger.info("="*60)

        return True

    except Exception as e:
        logger.error(f"Autoencoder testing failed: {e}", exc_info=True)
        return False

if __name__ == '__main__':
    success = test_autoencoder_directly()
    sys.exit(0 if success else 1)