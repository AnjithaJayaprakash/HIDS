# IDS Runtime System

Real-time Intrusion Detection System using machine learning models.

## Directory Structure

```
ids_runtime/
│
├── models/                    # Trained models and artifacts
│   ├── ae_model.keras        # Autoencoder model (place your model here)
│   ├── lgbm_model.txt        # LightGBM model (place your model here)
│   ├── preprocessor.pkl      # Feature preprocessor (place your model here)
│   ├── feature_order.txt     # Feature names in order
│   └── ae_thresholds.json    # Detection thresholds
│
├── realtime/                  # Real-time processing modules
│   ├── packet_sniffer.py     # Packet capture
│   ├── flow_aggregator.py    # Flow aggregation
│   ├── feature_builder.py    # Feature extraction
│   └── inference_engine.py   # Model inference
│
├── utils/                     # Utility modules
│   ├── loader.py             # Model loading
│   └── logger.py             # Logging configuration
│
└── main.py                    # Main entry point
```

## Installation

Install required dependencies:

```bash
pip install numpy pandas scikit-learn lightgbm tensorflow scapy joblib
```

## Usage

### Place Your Models

Before running, place your trained models in the `models/` directory:
- `ae_model.keras` - Your trained autoencoder
- `lgbm_model.txt` - Your trained LightGBM model
- `preprocessor.pkl` - Your fitted preprocessor
- Update `feature_order.txt` with your actual feature names
- Update `ae_thresholds.json` with your calibrated thresholds

### Run the IDS

```bash
# Run with default settings
python main.py

# Specify models directory
python main.py --models-dir path/to/models

# Specify network interface
python main.py --interface eth0

# Set flow timeout
python main.py --flow-timeout 120
```

### Command Line Arguments

- `--models-dir`: Directory containing model files (default: 'models')
- `--interface`: Network interface to monitor (default: None, uses system default)
- `--flow-timeout`: Flow expiration timeout in seconds (default: 60)

## Features

- **Real-time packet capture**: Captures network packets using Scapy
- **Flow aggregation**: Groups packets into network flows based on 5-tuple
- **Feature extraction**: Extracts statistical features from flows
- **Anomaly detection**: Uses autoencoder to detect anomalous flows
- **Attack classification**: Classifies detected attacks using LightGBM
- **Logging**: Comprehensive logging of all detections

## Requirements

- Python 3.8+
- Administrator/root privileges (for packet capture)
- Network interface in promiscuous mode (for packet capture)

## Notes

⚠️ **Administrator privileges required**: Packet capture requires elevated privileges.

⚠️ **Model files**: The system requires trained models. Place your models in the `models/` directory before running.
