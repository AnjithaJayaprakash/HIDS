"""
Inspect the loaded preprocessor to understand its structure
"""
import sys
from pathlib import Path

sys.path.append(str(Path(__file__).parent))

from utils.loader import ModelLoader

def inspect_preprocessor():
    models_dir = Path(__file__).parent / 'models'
    loader = ModelLoader(str(models_dir))
    components = loader.load_all()

    preprocessor_ae = components['preprocessor_ae']
    preprocessor = components['preprocessor']

    print("=== AE Preprocessor ===")
    print(f"Type: {type(preprocessor_ae)}")
    print(f"Has feature_cols: {hasattr(preprocessor_ae, 'feature_cols')}")
    if hasattr(preprocessor_ae, 'feature_cols'):
        print(f"feature_cols length: {len(preprocessor_ae.feature_cols)}")
        print(f"First 10 feature_cols: {preprocessor_ae.feature_cols[:10]}")

    print(f"Has feature_order_: {hasattr(preprocessor_ae, 'feature_order_')}")
    if hasattr(preprocessor_ae, 'feature_order_'):
        print(f"feature_order_ length: {len(preprocessor_ae.feature_order_)}")
        print(f"First 10 feature_order_: {preprocessor_ae.feature_order_[:10]}")

    print("\n=== LGBM Preprocessor ===")
    print(f"Type: {type(preprocessor)}")
    print(f"Has feature_cols: {hasattr(preprocessor, 'feature_cols')}")
    if hasattr(preprocessor, 'feature_cols'):
        print(f"feature_cols length: {len(preprocessor.feature_cols)}")
        print(f"First 10 feature_cols: {preprocessor.feature_cols[:10]}")

    print(f"Has feature_order_: {hasattr(preprocessor, 'feature_order_')}")
    if hasattr(preprocessor, 'feature_order_'):
        print(f"feature_order_ length: {len(preprocessor.feature_order_)}")
        print(f"First 10 feature_order_: {preprocessor.feature_order_[:10]}")

if __name__ == '__main__':
    inspect_preprocessor()