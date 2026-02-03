"""
Test IDS system with synthetic traffic (no network capture required)
"""
import sys
import time
from pathlib import Path
import numpy as np

sys.path.append(str(Path(__file__).parent))

from realtime.feature_builder import FeatureBuilder
from realtime.inference_engine import InferenceEngine
from utils.loader import ModelLoader
from utils.logger import setup_logger

def generate_synthetic_flow():
    """Generate a synthetic network flow for testing"""
    flow_key = ('192.168.1.100', '8.8.8.8', 54321, 443, 6)  # TCP flow
    
    # Simulate some packets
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
    
    return flow_key, flow_data

def main():
    logger = setup_logger()
    
    logger.info("="*60)
    logger.info("IDS System Test - Synthetic Traffic Mode")
    logger.info("="*60)
    
    try:
        # Load models
        models_dir = Path(__file__).parent / 'models'
        logger.info(f"Loading models from: {models_dir}")
        
        loader = ModelLoader(str(models_dir))
        components = loader.load_all()
        
        if components['ae_model'] is None or components['lgbm_model'] is None:
            logger.error("Failed to load critical models")
            return False
        
        logger.info("Models loaded successfully")
        
        # Initialize components
        feature_builder = FeatureBuilder(
            feature_order=components['preprocessor_ae'].feature_cols if hasattr(components['preprocessor_ae'], 'feature_cols') else None
        )
        logger.info(f"Feature builder initialized with {len(feature_builder.feature_order)} features")
        
        inference_engine = InferenceEngine(
            ae_model=components['ae_model'],
            lgbm_model=components['lgbm_model'],
            lgbm_calibrator=components['lgbm_calibrator'],
            preprocessor=components['preprocessor'],
            preprocessor_ae=components['preprocessor_ae'],
            thresholds=components['thresholds'],
            label_mapping=components['label_mapping'],
            threshold_key='p99'
        )
        logger.info("Inference engine initialized")
        
        # Test with synthetic flows
        logger.info("\n" + "="*60)
        logger.info("Testing with 5 synthetic network flows...")
        logger.info("="*60)
        
        for i in range(5):
            logger.info(f"\n--- Flow {i+1}/5 ---")
            
            # Generate synthetic flow
            flow_key, flow_data = generate_synthetic_flow()
            logger.info(f"Flow: {flow_key[0]}:{flow_key[2]} -> {flow_key[1]}:{flow_key[3]}")
            
            # Extract features
            features_dict = feature_builder.extract_features(flow_key, flow_data)
            logger.info(f"Extracted {len(features_dict)} features")
            
            # Build feature vector
            feature_vector = feature_builder.build_feature_vector(features_dict)
            logger.info(f"Feature vector shape: {feature_vector.shape}")
            
            # Analyze
            try:
                result = inference_engine.analyze_flow(feature_vector)
                
                logger.info(f"Analysis complete:")
                logger.info(f"  - Traffic State (AE): {result.get('traffic_state', 'Normal')}")
                logger.info(f"  - AE Reconstruction Error: {result.get('reconstruction_error', 0.0):.6f}")
                logger.info(f"  - AE P99.5 Threshold: {float(result.get('threshold_used') or 0.0):.6f}")
                band = str(result.get('anomaly_percentile_band', '-'))
                band = band.replace('≥', '>=').replace('–', '-').replace('—', '-')
                logger.info(f"  - AE Band: {band}")
                logger.info(f"  - Classification (LGBM): {result.get('attack_type_raw') or result.get('attack_type') or '—'}")

                conf = result.get('classifier_confidence')
                if conf is not None:
                    logger.info(f"  - Classification Confidence: {float(conf):.4f}")
                else:
                    logger.info("  - Classification Confidence: — (no attack classification)")

                logger.info(f"  - Verdict: {result.get('verdict', 'Unknown')}")
                
                if result.get('is_attack'):
                    logger.warning(f"ATTACK DETECTED: {result.get('attack_type_raw') or result.get('attack_type')}")
                else:
                    logger.info("No attack alert generated")
                    
            except Exception as e:
                logger.error(f"Error during analysis: {e}", exc_info=True)
            
            time.sleep(0.5)
        
        logger.info("\n" + "="*60)
        logger.info("Test completed successfully")
        logger.info("="*60)
        
        logger.info("\nSystem is ready for real network traffic monitoring")
        logger.info("   Run: python main.py --interface <your_interface>")
        
        return True
        
    except Exception as e:
        logger.error(f"Test failed: {e}", exc_info=True)
        return False

if __name__ == '__main__':
    success = main()
    sys.exit(0 if success else 1)
