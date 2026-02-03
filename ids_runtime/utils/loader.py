"""
Model Loader Module
Loads trained models and preprocessing artifacts
"""
import os
import json
import joblib
import tensorflow as tf
import lightgbm as lgb
import logging
from pathlib import Path

# Import custom preprocessor classes BEFORE loading pickles
# This ensures they're available when unpickling
from .preprocessors import Preprocessor, AEPreprocessorFixed, SimpleCalibrator, FrequencyEncoder


class ModelLoader:
    def __init__(self, models_dir):
        """
        Initialize model loader
        
        Args:
            models_dir: Directory containing model files
        """
        self.models_dir = Path(models_dir)
        self.logger = logging.getLogger(__name__)
        
        if not self.models_dir.exists():
            self.logger.error(f"Models directory not found: {models_dir}")
            raise FileNotFoundError(f"Models directory not found: {models_dir}")
        
        self.logger.info(f"Initialized ModelLoader with directory: {models_dir}")
    
    def load_autoencoder(self, model_path='ae_best.keras'):
        """
        Load Keras autoencoder model
        
        Args:
            model_path: Path to model file (relative to models_dir)
        
        Returns:
            Loaded Keras model or None if loading fails
        """
        full_path = self.models_dir / model_path
        
        if not full_path.exists():
            self.logger.error(f"Autoencoder model not found at {full_path}")
            return None
        
        try:
            model = tf.keras.models.load_model(str(full_path))
            self.logger.info(f"Loaded autoencoder from {full_path} (size: {full_path.stat().st_size / 1024:.2f} KB)")
            self.logger.info(f"Model input shape: {model.input_shape}, output shape: {model.output_shape}")
            return model
        except Exception as e:
            self.logger.error(f"Error loading autoencoder: {e}", exc_info=True)
            return None
    
    def load_lgbm(self, model_path='lgbm_model.txt'):
        """
        Load LightGBM model
        
        Args:
            model_path: Path to model file (relative to models_dir)
        
        Returns:
            Loaded LightGBM Booster or None if loading fails
        """
        full_path = self.models_dir / model_path
        
        if not full_path.exists():
            self.logger.error(f"LightGBM model not found at {full_path}")
            return None
        
        try:
            model = lgb.Booster(model_file=str(full_path))
            self.logger.info(f"Loaded LightGBM from {full_path} (size: {full_path.stat().st_size / 1024:.2f} KB)")
            self.logger.info(f"Model has {model.num_trees()} trees and {model.num_feature()} features")
            return model
        except Exception as e:
            self.logger.error(f"Error loading LightGBM: {e}", exc_info=True)
            return None
    
    def load_calibrator(self, calibrator_path='lgbm_calibrator.pkl'):
        """
        Load LightGBM probability calibrator
        
        Args:
            calibrator_path: Path to calibrator file (relative to models_dir)
        
        Returns:
            Loaded calibrator or None if loading fails
        """
        full_path = self.models_dir / calibrator_path
        
        if not full_path.exists():
            self.logger.warning(f"Calibrator not found at {full_path}, will use uncalibrated probabilities")
            return None
        
        try:
            # Monkeypatch __main__ to make pickle find the custom classes
            import sys
            import types
            main_module = sys.modules['__main__']
            
            # Add preprocessor classes to __main__ for unpickling
            main_module.SimpleCalibrator = SimpleCalibrator
            main_module.Preprocessor = Preprocessor
            main_module.AEPreprocessorFixed = AEPreprocessorFixed
            main_module.FrequencyEncoder = FrequencyEncoder
            
            calibrator = joblib.load(str(full_path))
            
            self.logger.info(f"Loaded calibrator from {full_path}")
            return calibrator
        except Exception as e:
            self.logger.error(f"Error loading calibrator: {e}", exc_info=True)
            return None
    
    def load_preprocessor(self, preprocessor_path='preprocessor.pkl'):
        """
        Load preprocessing pipeline for LGBM
        
        Args:
            preprocessor_path: Path to preprocessor file (relative to models_dir)
        
        Returns:
            Loaded preprocessor or None if loading fails
        """
        full_path = self.models_dir / preprocessor_path
        
        if not full_path.exists():
            self.logger.error(f"Preprocessor not found at {full_path}")
            return None
        
        try:
            # Monkeypatch __main__ to make pickle find the custom classes
            import sys
            main_module = sys.modules['__main__']
            
            # Add preprocessor classes to __main__ for unpickling
            main_module.Preprocessor = Preprocessor
            main_module.SimpleCalibrator = SimpleCalibrator
            main_module.AEPreprocessorFixed = AEPreprocessorFixed
            main_module.FrequencyEncoder = FrequencyEncoder
            
            preprocessor = joblib.load(str(full_path))
            self.logger.info(f"Loaded preprocessor from {full_path}")
            return preprocessor
        except Exception as e:
            self.logger.error(f"Error loading preprocessor: {e}", exc_info=True)
            return None
    
    def load_preprocessor_ae(self, preprocessor_path='preprocessor_ae.pkl'):
        """
        Load preprocessing pipeline for Autoencoder
        
        Args:
            preprocessor_path: Path to AE preprocessor file (relative to models_dir)
        
        Returns:
            Loaded preprocessor or None if loading fails
        """
        full_path = self.models_dir / preprocessor_path
        
        if not full_path.exists():
            self.logger.error(f"AE Preprocessor not found at {full_path}")
            return None
        
        try:
            # Monkeypatch __main__ to make pickle find the custom classes
            import sys
            main_module = sys.modules['__main__']
            
            # Add preprocessor classes to __main__ for unpickling
            main_module.AEPreprocessorFixed = AEPreprocessorFixed
            main_module.Preprocessor = Preprocessor
            main_module.SimpleCalibrator = SimpleCalibrator
            main_module.FrequencyEncoder = FrequencyEncoder
            
            preprocessor = joblib.load(str(full_path))
            self.logger.info(f"Loaded AE preprocessor from {full_path}")
            return preprocessor
        except Exception as e:
            self.logger.error(f"Error loading AE preprocessor: {e}", exc_info=True)
            return None
    
    def load_feature_order(self, feature_path='feature_order.txt'):
        """
        Load feature order list
        
        Args:
            feature_path: Path to feature order file (relative to models_dir)
        
        Returns:
            List of feature names
        """
        full_path = self.models_dir / feature_path

        def _read_lines(path: Path) -> list[str]:
            features: list[str] = []
            with open(path, 'r', encoding='utf-8') as f:
                for line in f:
                    line = line.strip()
                    if line and not line.startswith('#'):
                        features.append(line)
            return features

        if not full_path.exists():
            self.logger.error(f"Feature order file not found at {full_path}")
            return []

        try:
            features = _read_lines(full_path)

            # The repo historically shipped a placeholder `feature_order.txt`.
            # Prefer the real CIC feature list if present.
            placeholder_markers = (
                'placeholder feature order',
                'replace with actual feature names',
            )
            is_placeholder = False
            try:
                raw = full_path.read_text(encoding='utf-8', errors='ignore').lower()
                is_placeholder = any(m in raw for m in placeholder_markers) or len(features) < 50
            except Exception:
                is_placeholder = len(features) < 50

            if is_placeholder:
                alt = self.models_dir / 'feature_names_129.txt'
                if alt.exists():
                    alt_features = _read_lines(alt)
                    if len(alt_features) >= 100:
                        self.logger.warning(
                            "Using %s (%d features) instead of placeholder %s (%d features)",
                            alt.name,
                            len(alt_features),
                            full_path.name,
                            len(features),
                        )
                        return alt_features

            self.logger.info(f"Loaded {len(features)} features from {full_path}")
            return features
        except Exception as e:
            self.logger.error(f"Error loading feature order: {e}", exc_info=True)
            return []
    
    def load_thresholds(self, threshold_path='ae_thresholds.json'):
        """
        Load detection thresholds
        
        Args:
            threshold_path: Path to thresholds file (relative to models_dir)
        
        Returns:
            Dictionary of thresholds (p95, p99, p995, p999)
        """
        full_path = self.models_dir / threshold_path
        
        if not full_path.exists():
            self.logger.error(f"Thresholds file not found at {full_path}")
            return {'p99': 0.05}  # Default fallback
        
        try:
            with open(full_path, 'r') as f:
                thresholds = json.load(f)
            self.logger.info(f"Loaded thresholds from {full_path}: {thresholds}")
            return thresholds
        except Exception as e:
            self.logger.error(f"Error loading thresholds: {e}", exc_info=True)
            return {'p99': 0.05}
    
    def load_label_normalizer(self, mapping_path='label_mapping.json'):
        """Load dataset-label normalizer mapping (raw label -> canonical family)."""
        full_path = self.models_dir / mapping_path
        if not full_path.exists():
            self.logger.warning(f"Label normalizer not found at {full_path}")
            return {}
        try:
            with open(full_path, 'r') as f:
                mapping = json.load(f)
            self.logger.info(f"Loaded label normalizer from {full_path} ({len(mapping)} entries)")
            return mapping
        except Exception as e:
            self.logger.error(f"Error loading label normalizer: {e}", exc_info=True)
            return {}

    def load_class_index_mapping(self, mapping_path='class_index_mapping.json'):
        """Load mapping from class index -> UI-friendly attack name."""
        full_path = self.models_dir / mapping_path
        if not full_path.exists():
            self.logger.warning(f"Class-index mapping not found at {full_path}")
            return {}
        try:
            with open(full_path, 'r') as f:
                mapping = json.load(f)
            # Ensure keys are strings of ints
            cleaned = {str(k): str(v) for k, v in mapping.items()}
            self.logger.info(f"Loaded class-index mapping from {full_path} ({len(cleaned)} entries)")
            return cleaned
        except Exception as e:
            self.logger.error(f"Error loading class-index mapping: {e}", exc_info=True)
            return {}
    
    def load_canonical_schema(self, schema_path='canonical_schema.json'):
        """
        Load canonical feature schema
        
        Args:
            schema_path: Path to schema file (relative to models_dir)
        
        Returns:
            Dictionary with feature schema
        """
        full_path = self.models_dir / schema_path
        
        if not full_path.exists():
            self.logger.warning(f"Canonical schema not found at {full_path}")
            return {}
        
        try:
            with open(full_path, 'r') as f:
                schema = json.load(f)
            self.logger.info(f"Loaded canonical schema from {full_path} ({len(schema)} features)")
            return schema
        except Exception as e:
            self.logger.error(f"Error loading canonical schema: {e}", exc_info=True)
            return {}
    
    def load_all(self, ae_model_name='ae_best.keras', threshold_key='p99'):
        """
        Load all models and artifacts
        
        Args:
            ae_model_name: Which AE model to load ('ae_best.keras' or 'ae_model.keras')
            threshold_key: Which threshold to use ('p95', 'p99', 'p995', 'p999')
        
        Returns:
            dict: Dictionary containing all loaded components
        """
        self.logger.info("Loading all models and artifacts...")
        
        class_index_mapping = self.load_class_index_mapping()
        label_normalizer = self.load_label_normalizer()

        components = {
            'ae_model': self.load_autoencoder(ae_model_name),
            'lgbm_model': self.load_lgbm(),
            'lgbm_calibrator': self.load_calibrator(),
            'preprocessor': self.load_preprocessor(),
            'preprocessor_ae': self.load_preprocessor_ae(),
            'feature_order': self.load_feature_order(),
            'thresholds': self.load_thresholds(),
            'label_mapping': class_index_mapping,
            'label_normalizer': label_normalizer,
            'canonical_schema': self.load_canonical_schema(),
            'threshold_key': threshold_key
        }
        
        # Log what was successfully loaded
        loaded = [k for k, v in components.items() if v is not None and v != [] and v != {}]
        failed = [k for k, v in components.items() if v is None or v == [] or v == {}]
        
        self.logger.info(f"Successfully loaded: {', '.join(loaded)}")
        if failed:
            self.logger.warning(f"Failed to load: {', '.join(failed)}")
        
        return components
    
    def verify_models(self):
        """
        Verify all required model files exist
        
        Returns:
            dict: Dictionary with existence status of each file
        """
        required_files = {
            'ae_best.keras': self.models_dir / 'ae_best.keras',
            'lgbm_model.txt': self.models_dir / 'lgbm_model.txt',
            'lgbm_calibrator.pkl': self.models_dir / 'lgbm_calibrator.pkl',
            'preprocessor.pkl': self.models_dir / 'preprocessor.pkl',
            'preprocessor_ae.pkl': self.models_dir / 'preprocessor_ae.pkl',
            'feature_order.txt': self.models_dir / 'feature_order.txt',
            'ae_thresholds.json': self.models_dir / 'ae_thresholds.json',
            'label_mapping.json': self.models_dir / 'label_mapping.json',
            'class_index_mapping.json': self.models_dir / 'class_index_mapping.json',
        }
        
        status = {}
        for name, path in required_files.items():
            exists = path.exists()
            status[name] = exists
            if exists:
                self.logger.info(f"✓ {name} exists")
            else:
                self.logger.error(f"✗ {name} missing")
        
        return status
