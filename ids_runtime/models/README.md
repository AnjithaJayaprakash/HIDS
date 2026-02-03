# Model Artifacts

This folder contains the trained ML artifacts used by the host agent.

## Required files

- `ae_best.keras`: Autoencoder used for anomaly detection
- `lgbm_model.txt`: LightGBM classifier used to classify anomalous flows
- `feature_order.txt`: Feature column order expected by the models
- `ae_thresholds.json`: Thresholds used by the autoencoder

## Label / taxonomy files

- `class_index_mapping.json`: Maps LightGBM class indices (e.g. `0`, `1`, ...) to UI-friendly labels (e.g. `BENIGN`, `Port Scan`).
- `label_mapping.json`: Label normalizer mapping (dataset raw label -> canonical family). This is not used as the class-index mapping.
