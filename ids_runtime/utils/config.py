"""
Configuration Management
Handles system configuration and persistent storage
"""
import json
import logging
from pathlib import Path
from typing import Dict, Any, Optional
import threading


class ConfigManager:
    """Manages system configuration"""
    
    DEFAULT_CONFIG = {
        'interface': None,  # Will auto-select
        'enabled': True,
        'threshold_type': 'p99',  # p95, p99, p995, p999
        'threshold_value': 0.05,
        'alert_verbosity': 'medium',  # low, medium, high
        'auto_feedback': False,
        'csv_max_size_mb': 100,
        'retention_days': 7,
        'shap_top_k_features': 5,
        'packet_filter': None,  # BPF filter (e.g., 'tcp port 443')
        'flow_timeout_seconds': 120,
        'feature_extraction_timeout_ms': 5000,
        'inference_timeout_ms': 10000
    }
    
    def __init__(self, config_dir: Optional[Path] = None):
        """
        Initialize config manager
        
        Args:
            config_dir: Directory for config file
        """
        self.config_dir = Path(config_dir) if config_dir else Path.home() / '.ids_runtime'
        self.config_file = self.config_dir / 'config.json'
        self.logger = logging.getLogger(__name__)
        
        # Create directory if needed
        self.config_dir.mkdir(parents=True, exist_ok=True)
        
        # Load configuration
        self.config = dict(self.DEFAULT_CONFIG)
        self._load_from_file()
        
        # Thread safety
        self.lock = threading.RLock()
        
        self.logger.info(f"ConfigManager initialized (config: {self.config_file})")
    
    def _load_from_file(self):
        """Load configuration from file"""
        if not self.config_file.exists():
            self.logger.info(f"Config file not found, using defaults")
            self._save_to_file()
            return
        
        try:
            with open(self.config_file, 'r') as f:
                file_config = json.load(f)
            
            # Merge with defaults (allow new fields)
            self.config.update(file_config)
            self.logger.info(f"Loaded configuration from {self.config_file}")
        except Exception as e:
            self.logger.error(f"Error loading config: {e}, using defaults")
    
    def _save_to_file(self):
        """Save configuration to file"""
        try:
            with open(self.config_file, 'w') as f:
                json.dump(self.config, f, indent=2)
            self.logger.debug(f"Configuration saved to {self.config_file}")
        except Exception as e:
            self.logger.error(f"Error saving config: {e}")
    
    def get_config(self) -> Dict[str, Any]:
        """Get current configuration"""
        with self.lock:
            return dict(self.config)
    
    def get(self, key: str, default: Any = None) -> Any:
        """Get single config value"""
        with self.lock:
            return self.config.get(key, default)
    
    def set(self, key: str, value: Any) -> bool:
        """Set single config value"""
        with self.lock:
            self.config[key] = value
            self._save_to_file()
            self.logger.info(f"Config updated: {key} = {value}")
            return True
    
    def update_config(self, updates: Dict[str, Any]) -> bool:
        """Update multiple config values"""
        with self.lock:
            try:
                # Validate updates
                for key, value in updates.items():
                    if key in self.config:
                        self.config[key] = value
                    else:
                        self.logger.warning(f"Unknown config key: {key}")
                
                self._save_to_file()
                self.logger.info(f"Configuration updated: {len(updates)} values")
                return True
            except Exception as e:
                self.logger.error(f"Error updating config: {e}")
                return False
    
    def reset_to_defaults(self) -> bool:
        """Reset configuration to defaults"""
        with self.lock:
            self.config = dict(self.DEFAULT_CONFIG)
            self._save_to_file()
            self.logger.info("Configuration reset to defaults")
            return True
    
    def validate(self) -> bool:
        """Validate configuration"""
        with self.lock:
            # Validate threshold type
            if self.config['threshold_type'] not in ['p95', 'p99', 'p995', 'p999']:
                self.logger.error(f"Invalid threshold_type: {self.config['threshold_type']}")
                return False
            
            # Validate alert verbosity
            if self.config['alert_verbosity'] not in ['low', 'medium', 'high']:
                self.logger.error(f"Invalid alert_verbosity: {self.config['alert_verbosity']}")
                return False
            
            # Validate numeric values
            if not (0 < self.config['threshold_value'] < 1):
                self.logger.error(f"Invalid threshold_value: {self.config['threshold_value']}")
                return False
            
            if self.config['csv_max_size_mb'] <= 0:
                self.logger.error(f"Invalid csv_max_size_mb: {self.config['csv_max_size_mb']}")
                return False
            
            return True


class ThresholdConfig:
    """Helper class for threshold management"""
    
    THRESHOLDS = {
        'p95': 0.05,
        'p99': 0.05,
        'p995': 0.02,
        'p999': 0.01
    }
    
    @staticmethod
    def get_threshold(threshold_type: str) -> float:
        """Get threshold value by type"""
        return ThresholdConfig.THRESHOLDS.get(threshold_type, 0.05)
    
    @staticmethod
    def set_custom_threshold(threshold_type: str, value: float):
        """Set custom threshold value"""
        if threshold_type in ThresholdConfig.THRESHOLDS:
            ThresholdConfig.THRESHOLDS[threshold_type] = value
    
    @staticmethod
    def get_all_thresholds() -> Dict[str, float]:
        """Get all available thresholds"""
        return dict(ThresholdConfig.THRESHOLDS)
