"""
Test script to verify IDS system components
"""
import sys
from pathlib import Path

# Add parent directory to path
sys.path.append(str(Path(__file__).parent))

from utils.loader import ModelLoader
from utils.logger import setup_logger

def test_model_loading():
    """Test model loading"""
    logger = setup_logger()
    logger.info("Testing model loading...")
    
    models_dir = Path(__file__).parent / 'models'
    
    try:
        loader = ModelLoader(str(models_dir))
        
        # Verify files
        logger.info("\n" + "="*60)
        logger.info("Verifying model files...")
        logger.info("="*60)
        verification = loader.verify_models()
        
        all_exist = all(verification.values())
        if all_exist:
            logger.info("✓ All required model files are present")
        else:
            logger.error("✗ Some model files are missing")
            return False
        
        # Load all components
        logger.info("\n" + "="*60)
        logger.info("Loading all components...")
        logger.info("="*60)
        components = loader.load_all()
        
        # Check what loaded successfully
        success_count = 0
        for name, component in components.items():
            if component is not None and component != [] and component != {}:
                logger.info(f"✓ {name}: loaded")
                success_count += 1
            else:
                logger.error(f"✗ {name}: failed")
        
        logger.info("\n" + "="*60)
        logger.info(f"Summary: {success_count}/{len(components)} components loaded")
        logger.info("="*60)
        
        return success_count == len(components)
        
    except Exception as e:
        logger.error(f"Error during testing: {e}", exc_info=True)
        return False

def test_feature_builder():
    """Test feature builder"""
    logger = setup_logger()
    logger.info("\n" + "="*60)
    logger.info("Testing Feature Builder...")
    logger.info("="*60)
    
    try:
        from realtime.feature_builder import FeatureBuilder
        
        models_dir = Path(__file__).parent / 'models'
        feature_order_path = models_dir / 'feature_order.txt'
        
        fb = FeatureBuilder(feature_order_path=str(feature_order_path))
        logger.info(f"✓ Feature builder initialized with {len(fb.feature_order)} features")
        
        # Test with dummy flow data
        flow_key = ('192.168.1.1', '8.8.8.8', 12345, 80, 6)
        flow_data = {
            'packets': [
                {'timestamp': 0.0, 'size': 100, 'direction': 'forward'},
                {'timestamp': 0.1, 'size': 150, 'direction': 'forward'},
                {'timestamp': 0.2, 'size': 200, 'direction': 'backward'},
            ]
        }
        
        features = fb.extract_features(flow_key, flow_data)
        logger.info(f"✓ Extracted {len(features)} features from test flow")
        
        feature_vector = fb.build_feature_vector(features)
        logger.info(f"✓ Built feature vector with shape: {feature_vector.shape}")
        
        return True
        
    except Exception as e:
        logger.error(f"Error testing feature builder: {e}", exc_info=True)
        return False

def main():
    """Run all tests"""
    logger = setup_logger()
    
    logger.info("\n" + "#"*60)
    logger.info("# IDS System Component Test")
    logger.info("#"*60 + "\n")
    
    results = {}
    
    # Test model loading
    results['Model Loading'] = test_model_loading()
    
    # Test feature builder
    results['Feature Builder'] = test_feature_builder()
    
    # Summary
    logger.info("\n" + "="*60)
    logger.info("Test Summary")
    logger.info("="*60)
    
    for test_name, passed in results.items():
        status = "✓ PASS" if passed else "✗ FAIL"
        logger.info(f"{test_name}: {status}")
    
    all_passed = all(results.values())
    
    logger.info("="*60)
    if all_passed:
        logger.info("All tests PASSED! System is ready.")
    else:
        logger.error("Some tests FAILED. Please check the logs.")
    logger.info("="*60 + "\n")
    
    return all_passed

if __name__ == '__main__':
    success = main()
    sys.exit(0 if success else 1)
