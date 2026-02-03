"""
Custom preprocessor classes for IDS system
Imported from original training code in Colab
"""
import numpy as np
import pandas as pd
import joblib
import os
from sklearn.preprocessing import OneHotEncoder, StandardScaler, RobustScaler
from sklearn.isotonic import IsotonicRegression
from category_encoders import TargetEncoder


def compute_skewness(series):
    """Compute skewness of a series."""
    return float(series.skew()) if not series.isna().all() else 0.0


def compute_clip_quantiles(series, q_low, q_high):
    """Compute clip bounds from quantiles."""
    low = series.quantile(q_low)
    high = series.quantile(q_high)
    return float(low), float(high)


class FrequencyEncoder:
    """Encodes categories by their frequency (proportion)."""

    def __init__(self):
        self.mapping_ = {}
        self.default_ = 0.0

    def fit(self, series: pd.Series, y=None):
        counts = series.value_counts(normalize=True)
        self.mapping_ = counts.to_dict()
        self.default_ = 0.0
        return self

    def transform(self, series: pd.Series) -> np.ndarray:
        return series.map(self.mapping_).fillna(self.default_).values.astype(np.float32)

    def fit_transform(self, series: pd.Series, y=None) -> np.ndarray:
        self.fit(series, y)
        return self.transform(series)


class Preprocessor:
    """
    Production-grade preprocessor for IDS pipeline.
    Handles imputation, encoding, scaling, and sentinel replacement.
    """

    # Default sentinel values to replace with NaN
    DEFAULT_SENTINEL_MAP = {
        'init_fwd_win_bytes': [-1],
        'init_bwd_win_bytes': [-1],
    }

    def __init__(
        self,
        numeric_impute_strategy = None,
        skewness_threshold: float = 1.0,
        clip_quantiles = (0.001, 0.999),
        low_cardinality_ohe_threshold: int = 20,
        high_cardinality_target_threshold: int = 100000,
        scaler_for: str = 'ae',
        sentinel_map = None,
    ):
        """
        Args:
            numeric_impute_strategy: Override impute strategy ('mean' or 'median'). None=auto.
            skewness_threshold: If |skew| > threshold, use median else mean.
            clip_quantiles: (q_low, q_high) quantiles for clipping.
            low_cardinality_ohe_threshold: Categories <= this use OneHotEncoder.
            high_cardinality_target_threshold: Not used currently, reserved.
            scaler_for: 'ae' (RobustScaler) or 'clf' (StandardScaler).
            sentinel_map: Dict of {col: [sentinel_values]} to replace with NaN.
        """
        self.numeric_impute_strategy = numeric_impute_strategy
        self.skewness_threshold = skewness_threshold
        self.clip_quantiles = clip_quantiles
        self.low_cardinality_ohe_threshold = low_cardinality_ohe_threshold
        self.high_cardinality_target_threshold = high_cardinality_target_threshold
        self.scaler_for = scaler_for
        self.sentinel_map = sentinel_map or self.DEFAULT_SENTINEL_MAP.copy()

        # Fitted state
        self._fitted = False
        self.numeric_cols_ = []
        self.categorical_cols_ = []
        self.schema_metadata_ = {}
        self.feature_order_ = []
        self.encoders_ = {}
        self.scaler_ = None
        self.impute_values_ = {}
        self.clip_bounds_ = {}
        self.ohe_columns_ = {}

    def fit(self, df: pd.DataFrame, y = None):
        """Fit preprocessor on training data."""
        df = df.copy()

        # Identify numeric and categorical columns FIRST
        self.numeric_cols_ = df.select_dtypes(include=[np.number]).columns.tolist()
        self.categorical_cols_ = df.select_dtypes(include=['object', 'category']).columns.tolist()

        # NOW remove label columns to prevent leakage
        leakage_cols = [
            'label', 'label_canonical', 'label_original',
            'label_verified', 'label_confidence', 'label_flags'
        ]
        for col in leakage_cols:
            if col in self.numeric_cols_:
                self.numeric_cols_.remove(col)
            if col in self.categorical_cols_:
                self.categorical_cols_.remove(col)

        # Apply sentinel handling during fit
        for col, sentinels in self.sentinel_map.items():
            if col in df.columns:
                df[col] = df[col].replace(sentinels, np.nan)

        # FIT NUMERIC FEATURES
        for col in self.numeric_cols_:
            series = df[col]
            skew = compute_skewness(series)

            # Determine impute strategy
            if self.numeric_impute_strategy:
                strategy = self.numeric_impute_strategy
            else:
                strategy = 'median' if abs(skew) > self.skewness_threshold else 'mean'

            # Compute impute value
            if strategy == 'median':
                impute_val = float(series.median()) if not series.isna().all() else 0.0
            else:
                impute_val = float(series.mean()) if not series.isna().all() else 0.0

            if np.isnan(impute_val):
                impute_val = 0.0

            self.impute_values_[col] = impute_val

            # Compute clip bounds
            q_low, q_high = self.clip_quantiles
            clip_low, clip_high = compute_clip_quantiles(series, q_low, q_high)
            self.clip_bounds_[col] = (clip_low, clip_high)

            # Store metadata
            self.schema_metadata_[col] = {
                'dtype': 'numeric',
                'original_dtype': str(series.dtype),
                'impute_strategy': strategy,
                'impute_value': impute_val,
                'skewness': skew,
                'clip_q_low': clip_low,
                'clip_q_high': clip_high,
                'sentinel_values': self.sentinel_map.get(col, []),
            }

        # FIT CATEGORICAL FEATURES
        for col in self.categorical_cols_:
            series = df[col].astype(str).fillna('__MISSING__')
            n_unique = series.nunique()

            if n_unique <= self.low_cardinality_ohe_threshold:
                # OneHotEncoder
                encoder = OneHotEncoder(sparse_output=False, handle_unknown='ignore')
                encoder.fit(series.values.reshape(-1, 1))
                ohe_cols = [f'{col}__{cat}' for cat in encoder.categories_[0]]
                self.ohe_columns_[col] = ohe_cols
                self.encoders_[col] = encoder
                encoder_type = 'onehot'
                categories = list(encoder.categories_[0])
            else:
                # High cardinality: use TargetEncoder if y provided, else FrequencyEncoder
                if y is not None:
                    encoder = TargetEncoder(cols=[col], return_df=False)
                    temp_df = pd.DataFrame({col: series})
                    encoder.fit(temp_df, y)
                    encoder_type = 'target'
                    categories = None
                else:
                    # Fallback: FrequencyEncoder (documented behavior)
                    encoder = FrequencyEncoder()
                    encoder.fit(series)
                    encoder_type = 'frequency'
                    categories = None

                self.encoders_[col] = encoder

            self.schema_metadata_[col] = {
                'dtype': 'categorical',
                'n_unique': n_unique,
                'encoder_type': encoder_type,
                'categories': categories,
            }

        # FIT SCALER
        numeric_df = df[self.numeric_cols_].copy()
        for col in self.numeric_cols_:
            numeric_df[col] = numeric_df[col].fillna(self.impute_values_[col])
            low, high = self.clip_bounds_[col]
            numeric_df[col] = numeric_df[col].clip(low, high)

        if self.scaler_for == 'ae':
            self.scaler_ = RobustScaler()
        else:
            self.scaler_ = StandardScaler()

        if len(self.numeric_cols_) > 0:
            self.scaler_.fit(numeric_df.values)

        # BUILD FEATURE ORDER
        self.feature_order_ = []
        for col in self.numeric_cols_:
            self.feature_order_.append(col)
        for col in self.categorical_cols_:
            if col in self.ohe_columns_:
                self.feature_order_.extend(self.ohe_columns_[col])
            else:
                self.feature_order_.append(col)

        self._fitted = True
        return self

    def transform(
        self,
        df: pd.DataFrame,
        drop_na: bool = False,
        clip_extremes: bool = True,
    ):
        """Transform data using fitted preprocessor."""
        if not self._fitted:
            raise RuntimeError(
                'Preprocessor must be fit before transform. Call fit or fit_transform first.'
            )

        df = df.copy()

        # SENTINEL HANDLING
        for col, sentinels in self.sentinel_map.items():
            if col in df.columns:
                df[col] = df[col].replace(sentinels, np.nan)

        # ENSURE ALL EXPECTED COLUMNS EXIST
        for col in self.numeric_cols_:
            if col not in df.columns:
                df[col] = np.nan
        for col in self.categorical_cols_:
            if col not in df.columns:
                df[col] = np.nan

        # IMPUTE NUMERIC
        for col in self.numeric_cols_:
            df[col] = pd.to_numeric(df[col], errors='coerce')
            df[col] = df[col].fillna(self.impute_values_[col])

        # CLIP NUMERIC
        if clip_extremes:
            for col in self.numeric_cols_:
                low, high = self.clip_bounds_[col]
                df[col] = df[col].clip(low, high)

        # SCALE NUMERIC
        numeric_data = df[self.numeric_cols_].values
        if len(self.numeric_cols_) > 0:
            scaled_numeric = self.scaler_.transform(numeric_data)
        else:
            scaled_numeric = np.array([]).reshape(len(df), 0)

        # ENCODE CATEGORICAL
        encoded_parts = [scaled_numeric]
        for col in self.categorical_cols_:
            series = df[col].astype(str).fillna('__MISSING__')
            encoder = self.encoders_[col]
            meta = self.schema_metadata_[col]

            if meta['encoder_type'] == 'onehot':
                encoded = encoder.transform(series.values.reshape(-1, 1))
            elif meta['encoder_type'] == 'target':
                temp_df = pd.DataFrame({col: series})
                encoded = encoder.transform(temp_df)
                if encoded.ndim == 1:
                    encoded = encoded.reshape(-1, 1)
            else:  # frequency
                encoded = encoder.transform(series).reshape(-1, 1)

            encoded_parts.append(encoded.astype(np.float32))

        # COMBINE ALL FEATURES
        X = np.hstack(encoded_parts).astype(np.float32)

        # BUILD RESULT DATAFRAME
        result_df = pd.DataFrame(X, columns=self.feature_order_, index=df.index)

        # CHECK FOR NANS
        nan_cols = result_df.columns[result_df.isna().any()].tolist()
        if len(nan_cols) > 0:
            if drop_na:
                result_df = result_df.dropna()
                X = result_df.values.astype(np.float32)
            else:
                raise ValueError(
                    f'NaNs remain in columns after transform: {nan_cols}. '
                    f'Use drop_na=True to drop rows with NaN.'
                )

        return result_df, X

    def fit_transform(
        self,
        df: pd.DataFrame,
        y = None
    ):
        """Fit and transform in one step."""
        self.fit(df, y)
        return self.transform(df)

    def save(self, path: str):
        """Save preprocessor to pickle file."""
        os.makedirs(os.path.dirname(path) if os.path.dirname(path) else '.', exist_ok=True)
        joblib.dump(self, path)

        # Save feature order as text
        order_path = path.replace('.pkl', '_feature_order.txt')
        with open(order_path, 'w') as f:
            f.write('\n'.join(self.feature_order_))

        print(f'Saved: {path}')
        print(f'Saved: {order_path}')

    @classmethod
    def load(cls, path: str) -> 'Preprocessor':
        """Load preprocessor from pickle file."""
        return joblib.load(path)

    def get_schema_summary(self):
        """Return summary of schema metadata."""
        return {
            'n_numeric_features': len(self.numeric_cols_),
            'n_categorical_features': len(self.categorical_cols_),
            'n_total_output_features': len(self.feature_order_),
            'scaler_type': type(self.scaler_).__name__ if self.scaler_ else None,
            'sample_metadata': dict(list(self.schema_metadata_.items())[:3]),
        }


class AEPreprocessorFixed:
    """
    Fixed preprocessor with:
    1. Log-transform for skewed features
    2. Aggressive clipping BEFORE scaling
    3. Proper inf handling
    """

    # Features that need log-transform (typically rates, bytes, counts)
    LOG_TRANSFORM_PATTERNS = [
        'bytes', 'pkts', 'packets', 'len', 'size', 'duration', 'iat',
        'rate', '/s', 'seg', 'win', 'header', 'bulk'
    ]

    def __init__(self, clip_quantiles=(0.001, 0.999)):
        self.scaler = StandardScaler()
        self.feature_cols = []
        self.impute_values = {}
        self.clip_bounds = {}
        self.log_transform_cols = []
        self.clip_quantiles = clip_quantiles
        self._fitted = False

    def _should_log_transform(self, col_name):
        """Check if column should be log-transformed."""
        col_lower = col_name.lower()
        return any(p in col_lower for p in self.LOG_TRANSFORM_PATTERNS)

    def fit(self, df: pd.DataFrame):
        """Fit on BENIGN data only."""
        numeric_cols = df.select_dtypes(include=[np.number]).columns.tolist()
        exclude = ['label', 'label_canonical', 'label_original', 'label_verified',
                   'label_confidence', 'timestamp', 'Timestamp']
        self.feature_cols = [c for c in numeric_cols if c not in exclude
                             and not c.startswith('label')]

        print(f'Fitting on {len(self.feature_cols)} numeric features...')

        # Prepare data
        X = df[self.feature_cols].copy()

        # Replace sentinels and infinities
        X = X.replace([-1, np.inf, -np.inf], np.nan)

        for col in self.feature_cols:
            series = X[col].copy()

            # Compute median for imputation
            med = series.dropna().median()
            self.impute_values[col] = 0.0 if pd.isna(med) else float(med)

            # Impute for clip calculation
            series = series.fillna(self.impute_values[col])

            # Compute clip bounds on raw data
            q_low, q_high = self.clip_quantiles
            low = series.quantile(q_low)
            high = series.quantile(q_high)

            # Ensure valid bounds
            if pd.isna(low) or pd.isna(high) or low == high:
                low, high = 0.0, 1.0

            self.clip_bounds[col] = (float(low), float(high))

            # Check if should log-transform
            if self._should_log_transform(col):
                self.log_transform_cols.append(col)

        print(f'Log-transform columns: {len(self.log_transform_cols)}')

        # Now prepare data for scaler fitting
        X_processed = self._preprocess_array(X)
        self.scaler.fit(X_processed)
        self._fitted = True

        return self

    def _preprocess_array(self, X: pd.DataFrame) -> np.ndarray:
        """Apply preprocessing steps before scaling."""
        X = X.copy()

        for col in self.feature_cols:
            # Replace sentinels/infinities
            X[col] = X[col].replace([-1, np.inf, -np.inf], np.nan)

            # Impute
            X[col] = X[col].fillna(self.impute_values.get(col, 0))

            # Clip to bounds
            low, high = self.clip_bounds.get(col, (0, 1))
            X[col] = X[col].clip(low, high)

            # Log-transform if applicable (add 1 to handle zeros)
            if col in self.log_transform_cols:
                # Ensure non-negative before log
                X[col] = np.maximum(X[col], 0)
                X[col] = np.log1p(X[col])  # log(1 + x)

        # Final cleanup
        arr = X.values.astype(np.float32)
        arr = np.nan_to_num(arr, nan=0.0, posinf=0.0, neginf=0.0)

        return arr

    def transform(self, df: pd.DataFrame) -> np.ndarray:
        if not self._fitted:
            raise RuntimeError('Must fit before transform')

        X = df[self.feature_cols].copy()
        X_processed = self._preprocess_array(X)
        X_scaled = self.scaler.transform(X_processed)

        # Final clip to [-10, 10] to prevent extreme values
        X_scaled = np.clip(X_scaled, -10, 10)
        X_scaled = np.nan_to_num(X_scaled, nan=0.0, posinf=0.0, neginf=0.0)

        return X_scaled.astype(np.float32)

    def save(self, path):
        joblib.dump(self, path)
        print(f'Saved: {path}')

    @classmethod
    def load(cls, path):
        return joblib.load(path)


class SimpleCalibrator:
    """Isotonic calibration for multiclass probabilities."""
    def __init__(self):
        self.calibrators = []
        self.classes_ = None

    def fit(self, probs, y_true):
        self.classes_ = np.unique(y_true)
        n_classes = probs.shape[1]
        self.calibrators = []
        for i in range(n_classes):
            ir = IsotonicRegression(out_of_bounds='clip')
            y_binary = (y_true == i).astype(int)
            ir.fit(probs[:, i], y_binary)
            self.calibrators.append(ir)
        return self

    def predict_proba(self, probs):
        calibrated = np.column_stack([ir.predict(probs[:, i]) for i, ir in enumerate(self.calibrators)])
        sums = calibrated.sum(axis=1, keepdims=True)
        sums = np.where(sums == 0, 1, sums)
        return calibrated / sums

    def predict(self, probs):
        return np.argmax(self.predict_proba(probs), axis=1)
