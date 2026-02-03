# 🛡️ HIDS - Host-based Intrusion Detection System

A real-time network intrusion detection system with machine learning-powered threat classification, live dashboard visualization, and demo attack simulation capabilities.

---

## 📋 Table of Contents

1. [Overview](#overview)
2. [Architecture](#architecture)
3. [Prerequisites](#prerequisites)
4. [Installation](#installation)
5. [Project Structure](#project-structure)
6. [Running the System](#running-the-system)
7. [Demo Mode & Testing](#demo-mode--testing)
8. [Attack Testing](#attack-testing)
9. [API Reference](#api-reference)
10. [Troubleshooting](#troubleshooting)

---

## 🎯 Overview

This HIDS (Host-based Intrusion Detection System) monitors network traffic in real-time and uses machine learning to detect various attack types:

| Attack Type | Detection Method |
|-------------|------------------|
| **DDoS / SYN Flood** | High packet rates + SYN flag analysis |
| **Port Scan** | TCP SYN sweeps without responses |
| **Brute Force** | High connection rates to auth ports (SSH/FTP) |
| **Web Attacks** | SQL injection, XSS, LFI patterns |
| **Botnet C2** | Unusual high-port communication patterns |

### Key Features

- ✅ **Real-time packet capture** using Scapy
- ✅ **Flow aggregation** with bidirectional normalization
- ✅ **Autoencoder anomaly detection** for unknown threats
- ✅ **LightGBM classifier** trained on CIC-IDS2017 dataset
- ✅ **Demo mode** with tuned thresholds for demonstrations
- ✅ **Web dashboards** for monitoring and administration
- ✅ **Attack simulation** scripts for testing

---

## 🏗️ Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│                        HIDS Architecture                        │
├─────────────────────────────────────────────────────────────────┤
│                                                                 │
│  ┌─────────────┐    ┌─────────────┐    ┌─────────────────────┐ │
│  │   Packet    │───▶│    Flow     │───▶│  Feature Extraction │ │
│  │   Sniffer   │    │ Aggregator  │    │   (129 CIC features)│ │
│  └─────────────┘    └─────────────┘    └──────────┬──────────┘ │
│                                                    │            │
│                                                    ▼            │
│                     ┌──────────────────────────────────────┐   │
│                     │         Inference Engine             │   │
│                     │  ┌────────────┐  ┌────────────────┐  │   │
│                     │  │ Autoencoder│  │ LightGBM       │  │   │
│                     │  │ (Anomaly)  │──▶│ (Classification)│  │   │
│                     │  └────────────┘  └────────────────┘  │   │
│                     │         │                │           │   │
│                     │         ▼                ▼           │   │
│                     │  ┌─────────────────────────────┐     │   │
│                     │  │    Demo Heuristics         │     │   │
│                     │  │  (fallback for synthetic)  │     │   │
│                     │  └─────────────────────────────┘     │   │
│                     └──────────────────────────────────────┘   │
│                                      │                         │
│                                      ▼                         │
│  ┌─────────────┐    ┌─────────────────────────────────────┐   │
│  │   Alerts    │◀───│          Alert Manager              │   │
│  │   Storage   │    │  (persistence, statistics, API)     │   │
│  └─────────────┘    └─────────────────────────────────────┘   │
│                                                                 │
├─────────────────────────────────────────────────────────────────┤
│                         Web Layer                               │
│  ┌────────────────┐  ┌────────────────┐  ┌────────────────┐    │
│  │  IDS Runtime   │  │  Admin Dashboard│  │  User App      │    │
│  │  API (:5001)   │  │  (:5000)        │  │  (:5002)       │    │
│  └────────────────┘  └────────────────┘  └────────────────┘    │
└─────────────────────────────────────────────────────────────────┘
```

---

## 📦 Prerequisites

### System Requirements

- **OS**: Windows 10/11 (with Npcap) or Linux
- **Python**: 3.10 or higher
- **RAM**: 4GB minimum, 8GB recommended
- **Admin Rights**: Required for packet capture

### Windows-Specific Requirements

1. **Install Npcap** (required for packet capture):
   - Download from: https://npcap.com/
   - During installation, check **"Install Npcap in WinPcap API-compatible Mode"**

2. **Run terminals as Administrator** for packet sniffing

---

## 🚀 Installation

### Step 1: Clone/Download the Project

```powershell
cd C:\Users\YourUsername\Downloads
# Place the sem_proj folder here
cd sem_proj
```

### Step 2: Create Virtual Environment

```powershell
# Create virtual environment
python -m venv .venv

# Activate virtual environment (Windows PowerShell)
.\.venv\Scripts\Activate.ps1

# Or for Command Prompt
.\.venv\Scripts\activate.bat
```

### Step 3: Install Dependencies

```powershell
# Ensure pip is up to date
python -m pip install --upgrade pip

# Install all requirements
pip install -r requirements.txt
```

### Step 4: Verify Installation

```powershell
# Test that key packages are installed
python -c "import tensorflow; print('TensorFlow:', tensorflow.__version__)"
python -c "import lightgbm; print('LightGBM:', lightgbm.__version__)"
python -c "import scapy; print('Scapy: OK')"
python -c "import flask; print('Flask:', flask.__version__)"
```

---

## 📁 Project Structure

```
sem_proj/
├── .venv/                      # Python virtual environment
├── ids_runtime/                # Core IDS engine
│   ├── main.py                 # Main entry point
│   ├── api.py                  # REST API (port 5001)
│   ├── models/                 # ML models and thresholds
│   │   ├── ae_best.keras       # Autoencoder model
│   │   ├── lgbm_model.txt      # LightGBM classifier
│   │   ├── ae_thresholds.json  # Active thresholds
│   │   ├── ae_thresholds_demo.json      # Demo thresholds
│   │   └── ae_thresholds_production.json # Production thresholds
│   ├── realtime/               # Real-time processing
│   │   ├── packet_sniffer.py   # Packet capture
│   │   ├── flow_aggregator.py  # Flow management
│   │   ├── feature_builder.py  # CIC feature extraction
│   │   └── inference_engine.py # ML inference + heuristics
│   └── utils/                  # Utilities
│       ├── alert_manager.py    # Alert storage/retrieval
│       └── metrics.py          # Performance metrics
│
├── web_admin/                  # Admin dashboard (port 5000)
│   ├── app.py                  # Flask application
│   ├── client.py               # IDS runtime API client
│   ├── routes/                 # Dashboard routes
│   ├── templates/              # HTML templates
│   └── static/                 # CSS, JS, images
│
├── user_app/                   # User client app (port 5002)
│   ├── app.py                  # Flask application
│   ├── templates/              # HTML templates
│   └── static/                 # CSS, JS
│
├── demo_attack_live.py         # Attack simulation script
├── toggle_demo_mode.py         # Switch demo/production mode
├── requirements.txt            # Python dependencies
├── logs/                       # Runtime logs
└── README.md                   # This file
```

---

## 🖥️ Running the System

You need **3 separate terminals** to run the complete system. Open each terminal as **Administrator** (required for packet capture).

### Terminal Layout

```
┌─────────────────────────────────────────────────────────────┐
│  Terminal 1: IDS Runtime     │  Terminal 2: Admin Dashboard │
│  (Port 5001)                 │  (Port 5000)                 │
├──────────────────────────────┼──────────────────────────────┤
│  Terminal 3: Demo Attacks    │  Browser: localhost:5000     │
│  (Attack simulation)         │  (View dashboard)            │
└─────────────────────────────────────────────────────────────┘
```

---

### Terminal 1: IDS Runtime (Core Engine)

This is the main detection engine that captures packets and analyzes traffic.

```powershell
# Navigate to project directory
cd C:\Users\amans\Downloads\sem_proj

# Activate virtual environment
.\.venv\Scripts\Activate.ps1

# Start IDS Runtime
python -m ids_runtime.main --interface "Wi-Fi" --flow-timeout 20
```

**Command Options:**
| Option | Description | Default |
|--------|-------------|---------|
| `--interface` | Network interface to monitor | All interfaces |
| `--flow-timeout` | Seconds before flow expires | 60 |
| `--threshold` | Detection threshold (p95/p99/p995) | p99 |

**Expected Output:**
```
============================================================
Starting IDS Runtime System
============================================================
Models directory: ...\ids_runtime\models
Network interface: Wi-Fi
DEMO MODE ACTIVE: Adaptive thresholding DISABLED, heuristic attack detection ENABLED
============================================================
IDS Runtime is now ACTIVE and monitoring traffic
============================================================
 * Running on http://127.0.0.1:5001
```

---

### Terminal 2: Admin Dashboard (Web UI)

The web dashboard for monitoring alerts, flows, and system status.

```powershell
# Navigate to project directory
cd C:\Users\amans\Downloads\sem_proj

# Activate virtual environment
.\.venv\Scripts\Activate.ps1

# Start Admin Dashboard
python -m web_admin.app
```

**Expected Output:**
```
INFO - Flask app configured
INFO - Host Agent URL: http://127.0.0.1:5001
 * Running on http://127.0.0.1:5000
```

**Access the Dashboard:**
- Open browser: **http://localhost:5000**
- Main dashboard: **http://localhost:5000/dashboard**
- Alerts page: **http://localhost:5000/alerts**

---

### Terminal 3: User App (Optional Client)

A simplified user-facing application.

```powershell
# Navigate to project directory
cd C:\Users\amans\Downloads\sem_proj

# Activate virtual environment
.\.venv\Scripts\Activate.ps1

# Start User App
python -m user_app.app
```

**Access:** http://localhost:5002

---

## 🎮 Demo Mode & Testing

### Understanding Demo Mode

The system has two operating modes:

| Mode | Purpose | Thresholds | False Positives |
|------|---------|------------|-----------------|
| **Demo** | Demonstrations, testing | Low (sensitive) | More likely |
| **Production** | Real-world use | High (conservative) | Minimal |

Demo mode enables **heuristic detection** that can identify synthetic attack traffic even when the ML models classify it as benign.

---

### Checking Current Mode

```powershell
cd C:\Users\amans\Downloads\sem_proj
.\.venv\Scripts\Activate.ps1

python toggle_demo_mode.py --status
```

**Output:**
```
==================================================
  HIDS Threshold Status
==================================================
  Current Mode: DEMO
  
  Current Thresholds:
    p95: 0.0200
    p99: 0.0300
    p995: 0.0500
```

---

### Switch to Demo Mode

Use demo mode for demonstrations and testing:

```powershell
python toggle_demo_mode.py --demo
```

**Output:**
```
✓ Switched to DEMO mode
  - Lower thresholds for sensitive detection
  - Ideal for demonstrations
```

---

### Switch to Production Mode

Use production mode for real-world deployment:

```powershell
python toggle_demo_mode.py --prod
```

**Output:**
```
✓ Switched to PRODUCTION mode
  - Higher thresholds for fewer false positives
  - Ideal for real-world use
```

---

### After Switching Modes

⚠️ **Important**: After switching modes, you must **restart the IDS Runtime** for changes to take effect:

```powershell
# In Terminal 1, press Ctrl+C to stop, then restart:
python -m ids_runtime.main --interface "Wi-Fi" --flow-timeout 20
```

---

## 🔴 Attack Testing

### Demo Attack Script

The `demo_attack_live.py` script generates various attack traffic patterns for testing the IDS.

⚠️ **IMPORTANT**: 
- Run as **Administrator**
- Only use on networks you own/control
- The IDS Runtime must be running first

---

### Quick Test: DDoS Attack

```powershell
# Terminal 3 (Admin PowerShell)
cd C:\Users\amans\Downloads\sem_proj
.\.venv\Scripts\Activate.ps1

# Run DDoS attack simulation for 25 seconds
python demo_attack_live.py --iface "Wi-Fi" --attack ddos --duration 25
```

**Expected Output:**
```
============================================================
  🛡️  HIDS DEMO ATTACK GENERATOR
============================================================
  Interface: Wi-Fi
  Source IP: 192.168.1.2
  Target IP: 192.168.1.1
  Attack:    ddos
  Duration:  25s per attack
============================================================

============================================================
  🔴 ATTACK: DDOS / SYN FLOOD
  Started: 21:20:10
============================================================
  [2500 pkts] Rate: 475 pps | SYN: 2500 | Elapsed: 5.3s
  ...
  ✓ Sent 11100 packets (443 pps actual, 11100 SYN flags)
  
  👀 Check the dashboard for alerts!
```

---

### With Alert Verification

Automatically check if the IDS detected the attack:

```powershell
python demo_attack_live.py --iface "Wi-Fi" --attack ddos --duration 25 --verify-alerts
```

**Additional Output:**
```
  ✅ IDS runtime returned 3 recent alert(s):
    - DDoS (conf=95.0%) [Critical Attack] | 192.168.1.1:80 -> 192.168.1.2:50000
    - DDoS (conf=84.2%) [Confirmed Attack] | 192.168.1.2:15525 -> 45.138.125.197:443
```

---

### Available Attack Types

| Attack | Command | Description |
|--------|---------|-------------|
| **DDoS** | `--attack ddos` | SYN flood to port 80 |
| **Port Scan** | `--attack portscan` | TCP SYN sweep |
| **Brute Force** | `--attack bruteforce` | SSH login attempts |
| **Web Attack** | `--attack web` | SQL injection, XSS, LFI |
| **Botnet** | `--attack botnet` | C&C communication |
| **All** | `--attack all` | Run all attacks sequentially |

---

### Run All Attacks

```powershell
python demo_attack_live.py --iface "Wi-Fi" --attack all --duration 15
```

This runs each attack type for 15 seconds with delays between them.

---

### Attack Script Options

| Option | Description | Default |
|--------|-------------|---------|
| `--iface`, `-i` | Network interface (required) | - |
| `--attack`, `-a` | Attack type | `all` |
| `--duration`, `-d` | Seconds per attack | 20 |
| `--verify-alerts` | Query IDS for alerts after attack | False |
| `--verify-wait` | Seconds to wait before checking | 8 |
| `--runtime-url` | IDS runtime API URL | `http://127.0.0.1:5001` |

---

## 📊 Viewing Detection Results

### In the Dashboard

1. Open **http://localhost:5000/dashboard**
2. Look for:
   - **System Status Badge**: "Under Attack" (red) / "Needs Attention" (yellow)
   - **Confirmed Attacks** count in summary cards
   - **Recent Alerts** section with attack details

### In the IDS Runtime Logs

Watch Terminal 1 for detection messages:

```
INFO - [DEMO] DDoS detected: ports=80/50000, pkts=5000, pkts/s=450.0, syn=5000
INFO - [DEMO] Heuristic override: DDoS detected (confidence=95.00%)
INFO -    -> *** ATTACK DETECTED: DDoS (severity=Critical Attack) - ALERT GENERATED ***
```

### Via API

```powershell
# Get recent alerts
Invoke-RestMethod "http://localhost:5001/api/alerts?count=5" | ConvertTo-Json

# Get system status
Invoke-RestMethod "http://localhost:5001/api/status"

# Get statistics
Invoke-RestMethod "http://localhost:5001/api/statistics" | ConvertTo-Json
```

---

## 🔌 API Reference

### IDS Runtime API (Port 5001)

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/api/status` | GET | System status (running/stopped, flows, interface) |
| `/api/metrics` | GET | Current performance metrics |
| `/api/statistics` | GET | Detection statistics |
| `/api/alerts` | GET | Recent alerts (params: `count`, `offset`) |
| `/api/alerts/<id>` | GET | Single alert details |
| `/api/flows` | GET | Active network flows |
| `/api/packets` | GET | Recent captured packets |
| `/health` | GET | Health check |

### Admin Dashboard API (Port 5000)

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/api/realtime/snapshot` | GET | Consolidated dashboard data |
| `/api/realtime/packets` | GET | Recent packets (proxied) |
| `/alerts/<id>/feedback` | POST | Submit alert feedback |
| `/alerts/<id>/dismiss` | POST | Dismiss alert |

---

## 🔧 Troubleshooting

### Common Issues

#### 1. "Packet sniffer failed to start"

**Cause**: Missing Npcap or not running as Administrator

**Fix**:
```powershell
# Install Npcap from https://npcap.com/
# Right-click PowerShell -> "Run as Administrator"
```

#### 2. "TensorFlow protobuf error"

**Cause**: Version mismatch between TensorFlow and protobuf

**Fix**:
```powershell
pip install protobuf==3.20.3
# Or set environment variable:
$env:PROTOCOL_BUFFERS_PYTHON_IMPLEMENTATION = "python"
```

#### 3. "No attacks detected" during demo

**Checklist**:
1. ✅ Is IDS Runtime running? Check Terminal 1
2. ✅ Is demo mode enabled? Run `python toggle_demo_mode.py --status`
3. ✅ Did you restart IDS after switching modes?
4. ✅ Is the correct interface specified? (e.g., "Wi-Fi", "Ethernet")
5. ✅ Are you running as Administrator?

#### 4. "Import could not be resolved" in VS Code

**Cause**: VS Code not using the virtual environment

**Fix**: 
- Press `Ctrl+Shift+P` → "Python: Select Interpreter"
- Choose `.\.venv\Scripts\python.exe`

#### 5. Dashboard shows "Agent Unavailable"

**Cause**: IDS Runtime not running or wrong port

**Fix**:
- Ensure Terminal 1 shows "Running on http://127.0.0.1:5001"
- Check firewall isn't blocking port 5001

---

### Log Files

Logs are stored in the `logs/` directory:

| Log File | Description |
|----------|-------------|
| `ids_runtime_YYYYMMDD_HHMMSS.log` | IDS runtime detailed logs |
| `dashboard_stdout.txt` | Dashboard console output |

---

## 🧠 Machine Learning Pipeline

### Stage 1: Autoencoder (Anomaly Detection)

The autoencoder learns "normal" traffic patterns and flags deviations:

- **Input**: 129 CIC-IDS2017 features per flow
- **Output**: Reconstruction error score
- **Thresholds**: p95, p99, p995 percentiles

| Threshold | Traffic State | Action |
|-----------|---------------|--------|
| < p95 | Normal | No further analysis |
| p95 - p99 | Unusual | Log for review |
| p99 - p995 | Suspicious | Run classifier |
| > p995 | Highly Suspicious | Run classifier |

### Stage 2: LightGBM (Attack Classification)

When traffic is suspicious, LightGBM classifies the attack type:

- **Classes**: BENIGN, DDoS, DoS, PortScan, BruteForce, WebAttack, Bot, Infiltration, Heartbleed
- **Output**: Class probabilities + confidence score

### Stage 3: Demo Heuristics (Fallback)

In demo mode, if LGBM returns BENIGN but traffic looks suspicious, heuristics can override:

- **DDoS**: TCP + web port + high SYN count + high packet rate
- **PortScan**: TCP SYN-only packets without responses
- **BruteForce**: High connection rate to auth ports (22, 21, 3389)

---

## 📈 Performance Metrics

The system tracks various metrics available via `/api/metrics`:

| Metric | Description |
|--------|-------------|
| `packets_captured` | Total packets sniffed |
| `flows_processed` | Completed flow analyses |
| `active_flows` | Currently tracked flows |
| `attacks_confirmed` | Detected attack count |
| `detection_latency_ms` | Average analysis time |
| `cpu_percent` | System CPU usage |
| `memory_mb` | Memory consumption |

---

## 🎓 Quick Start Summary

```powershell
# ═══════════════════════════════════════════════════════════════
#  COMPLETE QUICK START GUIDE
# ═══════════════════════════════════════════════════════════════

# ─────────────────────────────────────────────────────────────────
# STEP 1: One-time Setup
# ─────────────────────────────────────────────────────────────────
cd C:\Users\amans\Downloads\sem_proj
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt

# ─────────────────────────────────────────────────────────────────
# STEP 2: Enable Demo Mode
# ─────────────────────────────────────────────────────────────────
python toggle_demo_mode.py --demo

# ─────────────────────────────────────────────────────────────────
# STEP 3: Start IDS Runtime (Terminal 1 - Run as Administrator)
# ─────────────────────────────────────────────────────────────────
cd C:\Users\amans\Downloads\sem_proj
.\.venv\Scripts\Activate.ps1
python -m ids_runtime.main --interface "Wi-Fi" --flow-timeout 20

# ─────────────────────────────────────────────────────────────────
# STEP 4: Start Dashboard (Terminal 2)
# ─────────────────────────────────────────────────────────────────
cd C:\Users\amans\Downloads\sem_proj
.\.venv\Scripts\Activate.ps1
python -m web_admin.app

# ─────────────────────────────────────────────────────────────────
# STEP 5: Open Dashboard in Browser
# ─────────────────────────────────────────────────────────────────
# http://localhost:5000/dashboard

# ─────────────────────────────────────────────────────────────────
# STEP 6: Run Demo Attack (Terminal 3 - Run as Administrator)
# ─────────────────────────────────────────────────────────────────
cd C:\Users\amans\Downloads\sem_proj
.\.venv\Scripts\Activate.ps1
python demo_attack_live.py --iface "Wi-Fi" --attack ddos --duration 25 --verify-alerts

# ─────────────────────────────────────────────────────────────────
# STEP 7: View Results
# ─────────────────────────────────────────────────────────────────
# - Check dashboard for red "Under Attack" badge
# - View alerts in "Recent Alerts" section
# - Check Terminal 1 logs for "*** ATTACK DETECTED ***" messages
```

---

## 📚 Additional Documentation

- [IDS Runtime README](ids_runtime/README.md) - Detailed runtime documentation
- [Web Admin README](web_admin/README.md) - Dashboard documentation
- [Models README](ids_runtime/models/README.md) - ML models information

---

## 🔒 Security Notes

- This system is designed for **defensive monitoring** only
- Attack scripts are for **testing on your own network** only
- Never use attack tools on networks without permission
- Keep models and thresholds updated for best detection

---

## 📝 License

This project is developed for educational purposes as a semester project.

---

## 👥 Contributors

- Aman (Developer)

---

*Last updated: February 2026*
