/**
 * HIDS Dashboard - Common JavaScript Utilities
 */

// Configuration
const CONFIG = {
    API_BASE: '/api',
    AGENT_URL: 'http://localhost:5001',
    REFRESH_INTERVAL: 5000  // 5 seconds
};

// Utility Functions
const Utils = {
    /**
     * Format timestamp to readable format
     */
    formatTime(timestamp) {
        if (!timestamp) return 'N/A';
        const date = new Date(timestamp);
        return date.toLocaleString();
    },

    /**
     * Format bytes to human-readable
     */
    formatBytes(bytes) {
        if (bytes === 0) return '0 B';
        const k = 1024;
        const sizes = ['B', 'KB', 'MB', 'GB'];
        const i = Math.floor(Math.log(bytes) / Math.log(k));
        return parseFloat((bytes / Math.pow(k, i)).toFixed(2)) + ' ' + sizes[i];
    },

    /**
     * Format percentage with decimal places
     */
    formatPercent(value, decimals = 1) {
        return (value * 100).toFixed(decimals) + '%';
    },

    /**
     * Make API call to backend
     */
    async apiCall(endpoint, options = {}) {
        const defaultOptions = {
            method: 'GET',
            headers: {
                'Content-Type': 'application/json'
            }
        };

        const mergedOptions = { ...defaultOptions, ...options };
        
        try {
            const response = await fetch(CONFIG.API_BASE + endpoint, mergedOptions);
            if (!response.ok) {
                throw new Error(`HTTP ${response.status}`);
            }
            return await response.json();
        } catch (error) {
            console.error('API Error:', error);
            throw error;
        }
    },

    /**
     * Show notification toast
     */
    showNotification(message, type = 'info', duration = 3000) {
        const alertDiv = document.createElement('div');
        alertDiv.className = `alert alert-${type} alert-dismissible fade show`;
        alertDiv.innerHTML = `
            ${message}
            <button type="button" class="btn-close" data-bs-dismiss="alert"></button>
        `;

        const container = document.querySelector('.alert-container') || document.body;
        container.insertBefore(alertDiv, container.firstChild);

        if (duration > 0) {
            setTimeout(() => alertDiv.remove(), duration);
        }

        return alertDiv;
    },

    /**
     * Show error notification
     */
    showError(message) {
        return this.showNotification(message, 'danger', 5000);
    },

    /**
     * Show success notification
     */
    showSuccess(message) {
        return this.showNotification(message, 'success', 3000);
    },

    /**
     * Debounce function
     */
    debounce(func, wait) {
        let timeout;
        return function executedFunction(...args) {
            const later = () => {
                clearTimeout(timeout);
                func(...args);
            };
            clearTimeout(timeout);
            timeout = setTimeout(later, wait);
        };
    },

    /**
     * Map alert taxonomy to a Bootstrap badge color.
     */
    getTaxonomyColor(taxonomyLevel) {
        const level = String(taxonomyLevel || '').toLowerCase();
        if (level === 'critical attack') return 'danger';
        if (level === 'confirmed attack') return 'danger';
        if (level === 'suspicious') return 'info';
        if (level === 'anomalous') return 'warning';
        if (level === 'informational') return 'secondary';
        return 'secondary';
    },

    /**
     * Legacy helpers (confidence-only). Prefer taxonomy-based severity.
     */
    getSeverityColor(confidence) {
        if (confidence > 0.8) return 'danger';
        if (confidence > 0.6) return 'warning';
        if (confidence > 0.4) return 'info';
        return 'secondary';
    },

    getSeverityLabel(confidence) {
        if (confidence > 0.8) return 'CRITICAL';
        if (confidence > 0.6) return 'HIGH';
        if (confidence > 0.4) return 'MEDIUM';
        return 'LOW';
    }
};

// Chart.js Global Options
const ChartDefaults = {
    responsive: true,
    maintainAspectRatio: true,
    plugins: {
        legend: {
            display: true,
            labels: {
                usePointStyle: true
            }
        }
    },
    scales: {
        y: {
            beginAtZero: true
        }
    }
};

// Auto-refresh functionality
class AutoRefresh {
    constructor(interval = CONFIG.REFRESH_INTERVAL) {
        this.interval = interval;
        this.timerId = null;
    }

    start() {
        this.timerId = setInterval(() => location.reload(), this.interval);
    }

    stop() {
        if (this.timerId) {
            clearInterval(this.timerId);
        }
    }

    updateInterval(newInterval) {
        this.stop();
        this.interval = newInterval;
        this.start();
    }
}

// Initialize on page load
document.addEventListener('DOMContentLoaded', function() {
    // Initialize tooltips and popovers if Bootstrap is available
    if (typeof bootstrap !== 'undefined') {
        // Initialize all tooltips
        document.querySelectorAll('[data-bs-toggle="tooltip"]').forEach(el => {
            new bootstrap.Tooltip(el);
        });

        // Initialize all popovers
        document.querySelectorAll('[data-bs-toggle="popover"]').forEach(el => {
            new bootstrap.Popover(el);
        });
    }

    // Set up global error handler
    window.addEventListener('unhandledrejection', event => {
        console.error('Unhandled Promise Rejection:', event.reason);
        Utils.showError('An error occurred. Please check the console.');
    });
});

// Export for use in other modules
if (typeof module !== 'undefined' && module.exports) {
    module.exports = { CONFIG, Utils, ChartDefaults, AutoRefresh };
}
