"""
SHAP-based explainability module for attack detection
Generates human-readable explanations for detected anomalies
"""
import numpy as np
import logging
from typing import Dict, List, Tuple, Any


class SHAPExplainer:
    """
    Generates SHAP value-based explanations for flow classifications
    """
    
    def __init__(self, model=None, feature_names: List[str] = None):
        """
        Initialize SHAP explainer
        
        Args:
            model: LightGBM model for generating SHAP values
            feature_names: List of feature names (129 for IDS)
        """
        self.model = model
        self.feature_names = feature_names or self._get_default_feature_names()
        self.logger = logging.getLogger(__name__)
        
        # Try to import SHAP for actual SHAP values
        try:
            import shap
            self.shap = shap
            self.shap_available = True
            self.logger.info("SHAP library available - will use for explanations")
        except ImportError:
            self.shap = None
            self.shap_available = False
            self.logger.warning("SHAP library not available - using feature importance fallback")
    
    def _get_default_feature_names(self) -> List[str]:
        """Get default CICSO feature names"""
        return [
            'Dst Port', 'Protocol', 'Flow Duration', 'Tot Fwd Pkts', 'Tot Bwd Pkts',
            'TotLen Fwd Pkts', 'TotLen Bwd Pkts', 'Fwd Pkt Len Max', 'Fwd Pkt Len Min',
            'Fwd Pkt Len Mean', 'Fwd Pkt Len Std', 'Bwd Pkt Len Max', 'Bwd Pkt Len Min',
            'Bwd Pkt Len Mean', 'Bwd Pkt Len Std', 'Flow Byts/s', 'Flow Pkts/s',
            'Flow IAT Mean', 'Flow IAT Std', 'Flow IAT Max', 'Flow IAT Min',
            'Fwd IAT Tot', 'Fwd IAT Mean', 'Fwd IAT Std', 'Fwd IAT Max', 'Fwd IAT Min',
            'Bwd IAT Tot', 'Bwd IAT Mean', 'Bwd IAT Std', 'Bwd IAT Max', 'Bwd IAT Min',
            'Fwd PSH Flags', 'Bwd PSH Flags', 'Fwd URG Flags', 'Bwd URG Flags',
            'Fwd Header Len', 'Bwd Header Len', 'Fwd Pkts/s', 'Bwd Pkts/s',
            'Pkt Len Min', 'Pkt Len Max', 'Pkt Len Mean', 'Pkt Len Std', 'Pkt Len Var',
            'FIN Flag Cnt', 'SYN Flag Cnt', 'RST Flag Cnt', 'PSH Flag Cnt', 'ACK Flag Cnt',
            'URG Flag Cnt', 'CWE Flag Count', 'ECE Flag Cnt', 'Down/Up Ratio', 'Pkt Size Avg',
            'Fwd Seg Size Avg', 'Bwd Seg Size Avg', 'Fwd Byts/b Avg', 'Fwd Pkts/b Avg',
            'Fwd Blk Rate Avg', 'Bwd Byts/b Avg', 'Bwd Pkts/b Avg', 'Bwd Blk Rate Avg',
            'Subflow Fwd Pkts', 'Subflow Fwd Byts', 'Subflow Bwd Pkts', 'Subflow Bwd Byts',
            'Init Fwd Win Byts', 'Init Bwd Win Byts', 'Fwd Act Data Pkts', 'Fwd Seg Size Min',
            'Active Mean', 'Active Std', 'Active Max', 'Active Min', 'Idle Mean', 'Idle Std',
            'Idle Max', 'Idle Min', 'Destination Port', 'Total Fwd Packets',
            'Total Backward Packets', 'Total Length of Fwd Packets', 'Total Length of Bwd Packets',
            'Fwd Packet Length Max', 'Fwd Packet Length Min', 'Fwd Packet Length Mean',
            'Fwd Packet Length Std', 'Bwd Packet Length Max', 'Bwd Packet Length Min',
            'Bwd Packet Length Mean', 'Bwd Packet Length Std', 'Flow Bytes/s', 'Flow Packets/s',
            'Fwd IAT Total', 'Bwd IAT Total', 'Fwd Header Length', 'Bwd Header Length',
            'Fwd Packets/s', 'Bwd Packets/s', 'Min Packet Length', 'Max Packet Length',
            'Packet Length Mean', 'Packet Length Std', 'Packet Length Variance', 'FIN Flag Count',
            'SYN Flag Count', 'RST Flag Count', 'PSH Flag Count', 'ACK Flag Count', 'URG Flag Count',
            'ECE Flag Count', 'Average Packet Size', 'Avg Fwd Segment Size', 'Avg Bwd Segment Size',
            'Fwd Header Length.1', 'Fwd Avg Bytes/Bulk', 'Fwd Avg Packets/Bulk', 'Fwd Avg Bulk Rate',
            'Bwd Avg Bytes/Bulk', 'Bwd Avg Packets/Bulk', 'Bwd Avg Bulk Rate', 'Subflow Fwd Packets',
            'Subflow Fwd Bytes', 'Subflow Bwd Packets', 'Subflow Bwd Bytes', 'Init_Win_bytes_forward',
            'Init_Win_bytes_backward', 'act_data_pkt_fwd', 'min_seg_size_forward'
        ]
    
    def explain_prediction(self, features: np.ndarray, prediction: int,
                          probabilities: np.ndarray,
                          attack_labels: Dict[int, str],
                          top_k: int = 5) -> Dict[str, Any]:
        """
        Generate explanation for a prediction
        
        Args:
            features: Feature vector (1x129 for IDS)
            prediction: Predicted class index
            probabilities: Class probabilities
            attack_labels: Mapping of class indices to attack type names
            top_k: Number of top features to include
        
        Returns:
            Dictionary with explanation details
        """
        try:
            # Try to compute actual SHAP values if available
            if self.shap_available and self.model is not None:
                return self._explain_with_shap(features, prediction, probabilities,
                                              attack_labels, top_k)
            else:
                # Fallback to feature importance
                return self._explain_with_importance(features, prediction, probabilities,
                                                    attack_labels, top_k)
        except Exception as e:
            self.logger.error(f"Error generating explanation: {e}")
            return self._get_fallback_explanation(prediction, attack_labels, top_k)
    
    def _explain_with_shap(self, features: np.ndarray, prediction: int,
                           probabilities: np.ndarray,
                           attack_labels: Dict[int, str],
                           top_k: int) -> Dict[str, Any]:
        """Generate explanation using actual SHAP values"""
        try:
            # Create explainer (background dataset would be beneficial but use global base)
            explainer = self.shap.TreeExplainer(self.model)
            
            # Get SHAP values
            shap_values = explainer.shap_values(features)
            
            # Handle multiclass case
            if isinstance(shap_values, list):
                # Multiclass - get SHAP values for predicted class
                shap_class = shap_values[prediction]
            else:
                shap_class = shap_values
            
            # Ensure proper shape
            if shap_class.ndim > 1:
                shap_class = shap_class[0]
            
            # Get absolute SHAP values for ranking
            abs_shap = np.abs(shap_class)
            top_indices = np.argsort(abs_shap)[-top_k:][::-1]
            
            # Build feature explanation list
            top_features = []
            for idx in top_indices:
                if idx < len(self.feature_names):
                    feature_name = self.feature_names[idx]
                    shap_value = float(shap_class[idx])
                    feature_value = float(features[0, idx]) if features.shape[1] > idx else 0.0
                    
                    top_features.append({
                        'name': feature_name,
                        'shap_value': shap_value,
                        'feature_value': feature_value,
                        'direction': 'positive' if shap_value > 0 else 'negative',
                        'impact': 'increases' if shap_value > 0 else 'decreases'
                    })
            
            # Generate summary
            attack_type = attack_labels.get(str(prediction), f"Class_{prediction}")
            summary = self._generate_summary(top_features, attack_type, probabilities[prediction])
            
            return {
                'method': 'SHAP',
                'top_features': top_features,
                'summary': summary,
                'base_value': float(explainer.expected_value) if hasattr(explainer, 'expected_value') else 0.0
            }
            
        except Exception as e:
            self.logger.warning(f"SHAP explanation failed: {e}, using fallback")
            return self._explain_with_importance(features, prediction, probabilities,
                                                attack_labels, top_k)
    
    def _explain_with_importance(self, features: np.ndarray, prediction: int,
                                 probabilities: np.ndarray,
                                 attack_labels: Dict[int, str],
                                 top_k: int) -> Dict[str, Any]:
        """Fallback explanation using feature values and model importance"""
        try:
            # Use feature magnitude as proxy for importance
            abs_features = np.abs(features[0])
            top_indices = np.argsort(abs_features)[-top_k:][::-1]
            
            top_features = []
            for idx in top_indices:
                if idx < len(self.feature_names):
                    feature_name = self.feature_names[idx]
                    feature_value = float(features[0, idx])
                    
                    # Determine if high or low value contributes to anomaly
                    is_high = feature_value > np.median(abs_features)
                    
                    top_features.append({
                        'name': feature_name,
                        'shap_value': feature_value,  # Approximate
                        'feature_value': feature_value,
                        'direction': 'positive' if is_high else 'negative',
                        'impact': 'increases' if is_high else 'decreases'
                    })
            
            # Generate summary
            attack_type = attack_labels.get(str(prediction), f"Class_{prediction}")
            summary = self._generate_summary(top_features, attack_type, probabilities[prediction])
            
            return {
                'method': 'FeatureImportance',
                'top_features': top_features,
                'summary': summary,
                'base_value': None
            }
            
        except Exception as e:
            self.logger.error(f"Importance explanation failed: {e}")
            return self._get_fallback_explanation(prediction, attack_labels, top_k)
    
    def _generate_summary(self, top_features: List[Dict], attack_type: str,
                         confidence: float) -> str:
        """Generate human-readable explanation summary"""
        if not top_features:
            return f"Detected as {attack_type} with {confidence:.1%} confidence."
        
        # Build explanation from top features
        feature_descriptions = []
        for feat in top_features[:3]:  # Top 3 features
            impact = feat['impact']
            name = feat['name'].lower()
            value = feat['feature_value']
            
            # Readable descriptions
            if 'duration' in name and value > 0:
                feature_descriptions.append(f"extended flow duration ({value:.1f}s)")
            elif 'packet' in name and 'max' in name and value > 0:
                feature_descriptions.append(f"very large packet sizes ({value:.0f}B)")
            elif 'flag' in name and value > 0:
                feature_descriptions.append(f"abnormal TCP flags (count: {value:.0f})")
            elif 'rate' in name and value > 0:
                feature_descriptions.append(f"unusually high data rate ({value:.0f})")
            else:
                feature_descriptions.append(f"{name} anomaly")
        
        # Construct summary
        if len(feature_descriptions) == 0:
            summary = f"Detected as {attack_type} with {confidence:.1%} confidence."
        elif len(feature_descriptions) == 1:
            summary = f"Detected {attack_type} due to {feature_descriptions[0]} (confidence: {confidence:.1%})."
        else:
            features_str = ', '.join(feature_descriptions[:-1]) + f", and {feature_descriptions[-1]}"
            summary = f"Detected {attack_type} due to {features_str} (confidence: {confidence:.1%})."
        
        return summary
    
    def _get_fallback_explanation(self, prediction: int, attack_labels: Dict[int, str],
                                 top_k: int) -> Dict[str, Any]:
        """Fallback explanation when everything else fails"""
        attack_type = attack_labels.get(str(prediction), f"Class_{prediction}")
        return {
            'method': 'Fallback',
            'top_features': [],
            'summary': f"Detected as {attack_type}. Detailed explanation unavailable.",
            'base_value': None
        }


class ExplanationFormatter:
    """Format SHAP explanations for different output formats"""
    
    @staticmethod
    def to_dict(explanation: Dict[str, Any]) -> Dict[str, Any]:
        """Return explanation as dictionary (JSON-serializable)"""
        return {
            'method': explanation.get('method', 'Unknown'),
            'top_features': explanation.get('top_features', []),
            'summary': explanation.get('summary', ''),
            'base_value': explanation.get('base_value')
        }
    
    @staticmethod
    def to_text(explanation: Dict[str, Any]) -> str:
        """Return explanation as human-readable text"""
        lines = []
        lines.append(f"Explanation Method: {explanation.get('method', 'Unknown')}")
        lines.append(f"Summary: {explanation.get('summary', '')}")
        
        if explanation.get('top_features'):
            lines.append("\nTop Contributing Features:")
            for i, feat in enumerate(explanation['top_features'], 1):
                shap_val = feat.get('shap_value', 0)
                direction = feat.get('direction', 'unknown')
                name = feat.get('name', 'Unknown')
                lines.append(f"  {i}. {name}: {shap_val:.4f} ({direction})")
        
        return '\n'.join(lines)
    
    @staticmethod
    def to_html(explanation: Dict[str, Any]) -> str:
        """Return explanation as HTML"""
        html = []
        html.append('<div class="explanation">')
        html.append(f'<p class="summary">{explanation.get("summary", "")}</p>')
        
        if explanation.get('top_features'):
            html.append('<div class="top-features">')
            html.append('<h4>Top Contributing Features:</h4>')
            html.append('<ul>')
            for feat in explanation['top_features']:
                shap_val = feat.get('shap_value', 0)
                name = feat.get('name', 'Unknown')
                direction = feat.get('direction', 'unknown')
                html.append(f'<li>{name}: <strong>{shap_val:.4f}</strong> ({direction})</li>')
            html.append('</ul>')
            html.append('</div>')
        
        html.append('</div>')
        return '\n'.join(html)
