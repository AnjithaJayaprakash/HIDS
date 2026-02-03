# HIDS Web Admin Dashboard

A Flask-based web interface for monitoring and controlling the Host Intrusion Detection System (HIDS). Provides real-time monitoring, alert management, explainability analysis, and offline traffic analysis capabilities.

## Features

### 🎯 Real-Time Monitoring
- **Live Dashboard**: System status, metrics, and active threats at a glance
- **Performance Metrics**: CPU, memory, network packet rate, detection latency
- **Active Flows**: Monitor current network flows and their detection status
- **Critical Alerts**: Immediate notification of high-confidence attacks

### 🔍 Alert Management
- **Alert History**: Browse all detected anomalies with pagination
- **Alert Details**: Full packet flow information with timestamps
- **SHAP Explanations**: Feature importance analysis for each detection
- **User Feedback**: Mark alerts as True/False Positive to improve the model
- **Alert Filtering**: Search and filter by attack type, severity, source IP

### 💡 Explainability
- **SHAP Feature Attribution**: See which network features contributed to each detection
- **Top Contributing Features**: Ranked list of most important features
- **Human-Readable Summaries**: Plain English explanations of why flows were flagged
- **Directional Impact**: Understand if features increased or decreased anomaly score

### 📊 Analytics Dashboard
- **Time-Series Charts**: CPU, memory, packet rates, latency trends
- **Detection Statistics**: Attack distribution by type, confidence levels
- **Network Insights**: Flow count trends, packet volume analysis
- **Export Data**: Download metrics for external analysis

### ⚙️ Configuration
- **Threshold Adjustment**: Set anomaly detection sensitivity (P95-P99.9)
- **Interface Selection**: Choose which network interface to monitor
- **SHAP Settings**: Enable/disable explanations, adjust detail level
- **Alert Verbosity**: Control which alerts are reported
- **Data Retention**: Configure how long alerts are kept

### 📈 Offline Analysis
- **CSV Upload**: Analyze historical network traffic files
- **Batch Processing**: Run full inference pipeline on datasets
- **SHAP Explanations**: Get feature importance for all detections
- **Export Results**: Download analysis in CSV, JSON, or HTML format

## Installation

### Prerequisites
- Python 3.8+
- Flask 2.0+
- Bootstrap 5.3+
- Chart.js 3.9+

### Setup

1. Install dependencies:
```bash
pip install flask flask-cors shap
```

2. Ensure the host agent is running:
```bash
python ids_runtime/main.py --interface eth0
```

3. Start the web dashboard:
```bash
python -m flask --app web_admin.app run --host 0.0.0.0 --port 5000
```

4. Access the dashboard:
```
http://localhost:5000
```

## Project Structure

```
web_admin/
├── app.py                 # Flask app factory and initialization
├── client.py              # HTTP client for host agent API
├── routes/                # URL route handlers
│   ├── __init__.py
│   ├── dashboard.py       # Main monitoring dashboard
│   ├── alerts.py          # Alert listing and details
│   ├── analytics.py       # Analytics and trends
│   ├── config.py          # Configuration management
│   └── csv_analysis.py    # Offline CSV processing
├── templates/             # Jinja2 HTML templates
│   ├── base.html          # Base layout template
│   ├── dashboard.html     # Dashboard page
│   ├── alerts.html        # Alert list page
│   ├── alert_detail.html  # Alert detail with explanation
│   ├── analytics.html     # Analytics dashboard
│   ├── config.html        # Configuration page
│   └── csv.html           # CSV analysis page
├── static/                # Static assets
│   ├── css/
│   │   └── style.css      # Custom styling
│   └── js/
│       ├── common.js      # Shared utilities
│       ├── dashboard.js   # Dashboard interactivity
│       └── alerts.js      # Alert page functionality
└── README.md              # This file
```

## Usage Guide

### Dashboard

The main dashboard provides a real-time overview:

1. **Status Cards**: Quick view of IDS status, active interface, flows, and alerts
2. **Metrics Cards**: CPU, memory, detection latency, and packet counts
3. **Critical Alerts Table**: High-confidence detections requiring attention
4. **Statistics Charts**: 
   - Attack distribution (pie chart)
   - Confidence levels (bar chart)

**Auto-refresh**: Dashboard automatically refreshes every 5 seconds

### Alerts

Browse and manage detected anomalies:

1. **Filter**: Search by attack type or severity
2. **Pagination**: Navigate through alert history
3. **View Detail**: Click "View" to see full flow details and explanation
4. **Feedback**: Mark alerts as TP/FP to help train the model
5. **Dismiss**: Remove alerts from active list

### Alert Detail

Each alert shows:

1. **Flow Information**:
   - Source/destination IP:port
   - Protocol, duration, packet count
   - Bytes transferred

2. **SHAP Explanation**:
   - Summary sentence explaining the detection
   - Top 5-10 contributing features
   - Impact percentage for each feature
   - Direction (positive/negative influence)

3. **User Feedback Section**:
   - Submit True/False Positive verdict
   - Optional comment field
   - Feedback timestamp

4. **Raw JSON Data**:
   - Complete alert structure for debugging

### Analytics

Monitor system and detection trends:

1. **Time Range Selection**: 1H, 6H, 24H, 7D
2. **System Metrics**:
   - CPU usage trend
   - Memory usage trend
   - Network packet rate
   - Active flows count
3. **Detection Metrics**:
   - Alerts generated over time
   - Detection latency trends
   - Attack type distribution
   - Confidence level distribution

### Configuration

Adjust system settings:

1. **Network Interface**: Select which interface to capture packets
2. **Anomaly Thresholds**:
   - P95 (5% false positive rate)
   - P99 (1% false positive rate)
   - P99.5 (0.5% false positive rate)
   - P99.9 (0.1% false positive rate)
3. **Alert Verbosity**: Low/Medium/High (what to report)
4. **Data Retention**: Days to keep historical alerts
5. **SHAP Configuration**: Enable explanations, set top-K features

Note: Interface changes require restart of host agent

### CSV Analysis

Analyze historical traffic files:

1. **Upload CSV**:
   - Format: src_ip, dst_ip, src_port, dst_port, protocol, duration, packets, bytes
   - Optional: Include SHAP explanations
   - Choose export format (CSV/JSON/HTML)

2. **View Results**:
   - Total flows analyzed
   - Anomalies detected
   - Table of attack detections

3. **Export Results**:
   - Download in chosen format
   - Includes SHAP explanations if requested
   - Suitable for reporting/analysis

## API Integration

The web dashboard communicates with the host agent via REST API on port 5001:

### Status Endpoints

- `GET /api/status` - Current IDS status
- `GET /api/metrics` - Current system metrics
- `GET /api/metrics/history` - Historical metrics (time-series)
- `GET /api/statistics` - Detection statistics

### Alert Endpoints

- `GET /api/alerts` - Alert list (paginated)
- `GET /api/alerts?offset=X&count=Y` - Paginated alerts
- `GET /api/alerts/<id>` - Alert detail with explanation
- `POST /api/alerts/<id>/feedback` - Submit feedback (TP/FP)
- `POST /api/alerts/<id>/dismiss` - Dismiss alert
- `GET /api/alerts/critical` - Critical alerts only

### Configuration Endpoints

- `GET /api/config` - Current configuration
- `POST /api/config` - Update configuration
- `POST /api/config/reset` - Reset to defaults

### Flow Endpoints

- `GET /api/flows` - Active flows

## Browser Compatibility

- Chrome/Chromium 90+
- Firefox 88+
- Safari 14+
- Edge 90+

Responsive design works on mobile, tablet, and desktop.

## Performance

- **Page Load**: < 1 second
- **Dashboard Refresh**: 5 seconds
- **Alert Fetch**: < 500ms for first 100 alerts
- **Analytics Load**: < 2 seconds
- **CSV Upload**: Depends on file size (linear)

## Security Considerations

### Current Implementation
- No authentication (localhost only)
- CORS enabled for localhost
- No encryption of API communication
- No rate limiting

### Recommended for Production
1. Enable HTTPS/TLS
2. Add user authentication (OAuth2, LDAP)
3. Implement CORS whitelist
4. Add rate limiting
5. Set secure cookies
6. Use API token authentication
7. Audit logging
8. Input validation and sanitization

## Troubleshooting

### Dashboard Shows "Agent Unavailable"
- Ensure host agent is running: `python ids_runtime/main.py`
- Check that agent is listening on port 5001
- Verify no firewall blocks localhost:5001

### Metrics Show "No Data"
- Wait 10+ seconds for metrics to accumulate
- Check that host agent has been running for > 1 minute
- Verify metrics collection is enabled in config

### Charts Not Displaying
- Check browser console for JavaScript errors
- Ensure Chart.js is loaded: Check for CDN connectivity
- Try clearing browser cache

### CSV Upload Fails
- Ensure CSV has required columns: src_ip, dst_ip, src_port, dst_port, protocol, duration, packets, bytes
- Check file encoding is UTF-8
- Verify file size < 100MB

### SHAP Explanations Unavailable
- Check that SHAP is enabled in configuration
- Ensure shap package is installed: `pip install shap`
- Verify model files are accessible

## Development

### Running Locally

```bash
# Development mode with debug
python -m flask --app web_admin.app --debug run

# Production mode
python -m gunicorn --bind 0.0.0.0:5000 web_admin.app:create_app()
```

### Adding New Routes

1. Create new file in `routes/` directory
2. Define blueprint and routes
3. Register in `app.py`:
```python
from .routes import new_route
app.register_blueprint(new_route.bp)
```

### Adding New Templates

1. Create new HTML file in `templates/`
2. Extend `base.html`:
```html
{% extends "base.html" %}
{% block title %}Page Title{% endblock %}
{% block content %}
  <!-- Content here -->
{% endblock %}
```

### Styling

- Colors defined in `static/css/style.css` CSS variables
- Bootstrap 5 classes for responsive layout
- Custom animations and transitions

## Future Enhancements

- [ ] WebSocket support for real-time alerts
- [ ] User authentication and authorization
- [ ] Role-based access control (admin, analyst, viewer)
- [ ] Alert suppression rules
- [ ] Custom alert triggers and actions
- [ ] Model retraining interface
- [ ] Packet capture integration
- [ ] GeoIP visualization
- [ ] Threat intelligence integration
- [ ] Audit logging and compliance reporting
- [ ] Dark mode theme
- [ ] Mobile app

## License

See main project LICENSE file.

## Support

For issues or questions:
1. Check troubleshooting section
2. Review browser console for errors
3. Check host agent logs
4. Examine Flask debug output
