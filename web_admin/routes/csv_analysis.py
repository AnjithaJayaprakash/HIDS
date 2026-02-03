"""
CSV analysis routes
"""
from flask import Blueprint, render_template, request, jsonify, current_app, send_file
from ..client import HostAgentClient
import logging
import csv
import io
import json


bp = Blueprint('csv_analysis', __name__, url_prefix='/csv')
logger = logging.getLogger(__name__)


@bp.route('/')
def csv_page():
    """CSV analysis page"""
    try:
        return render_template('csv.html')
    except Exception as e:
        logger.error(f"Error in csv_page: {e}")
        return render_template('csv.html', error=str(e))


@bp.route('/upload', methods=['POST'])
def upload_csv():
    """Upload and analyze CSV file"""
    try:
        if 'csv_file' not in request.files:
            return jsonify({'success': False, 'error': 'No file provided'}), 400
        
        file = request.files['csv_file']
        
        if file.filename == '':
            return jsonify({'success': False, 'error': 'No file selected'}), 400
        
        if not file.filename.endswith('.csv'):
            return jsonify({'success': False, 'error': 'File must be CSV format'}), 400
        
        include_explanations = request.form.get('include_explanations') == 'on'
        
        # Read CSV
        stream = io.StringIO(file.stream.read().decode('utf-8'), newline='')
        csv_reader = csv.DictReader(stream)
        
        flows = []
        for row in csv_reader:
            flows.append({
                'src_ip': row.get('src_ip'),
                'dst_ip': row.get('dst_ip'),
                'src_port': int(row.get('src_port', 0)),
                'dst_port': int(row.get('dst_port', 0)),
                'protocol': row.get('protocol', 'TCP'),
                'duration': float(row.get('duration', 0)),
                'packets': int(row.get('packets', 0)),
                'bytes': int(row.get('bytes', 0))
            })
        
        # Return basic results (placeholder for actual inference)
        results = {
            'total_flows': len(flows),
            'anomalies': [],  # Would be populated by actual inference
            'processing_time': 0.5
        }
        
        return jsonify({'success': True, 'results': results})
    except Exception as e:
        logger.error(f"Error uploading CSV: {e}")
        return jsonify({'success': False, 'error': str(e)}), 500


@bp.route('/export')
def export_csv():
    """Export analysis results"""
    try:
        export_format = request.args.get('format', 'csv')
        
        # Placeholder results
        results = {
            'total_flows': 100,
            'anomalies': [
                {'src_ip': '192.168.1.1', 'dst_ip': '10.0.0.1', 'attack': 'DoS', 'confidence': 0.95}
            ]
        }
        
        if export_format == 'csv':
            output = io.StringIO()
            writer = csv.DictWriter(output, fieldnames=['src_ip', 'dst_ip', 'attack', 'confidence'])
            writer.writeheader()
            writer.writerows(results['anomalies'])
            
            return send_file(
                io.BytesIO(output.getvalue().encode('utf-8')),
                mimetype='text/csv',
                as_attachment=True,
                download_name='analysis_results.csv'
            )
        elif export_format == 'json':
            return jsonify(results)
        elif export_format == 'html':
            return f"<html><body><h1>Analysis Results</h1><p>Total Flows: {results['total_flows']}</p></body></html>"
    except Exception as e:
        logger.error(f"Error exporting: {e}")
        return jsonify({'error': str(e)}), 500
