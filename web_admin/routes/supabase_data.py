"""
Supabase Data API for Federated Learning Review Dashboard

Provides endpoints to:
- Fetch all alerts from Supabase (collected from all clients)
- Mark alerts as reviewed/approved for training
- Export datasets for model retraining
- Get statistics about collected data
"""

from __future__ import annotations

import json
import logging
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

from flask import Blueprint, jsonify, request, Response

logger = logging.getLogger(__name__)

# Indian Standard Time
IST = timezone(timedelta(hours=5, minutes=30))

# Try to import database module
try:
    from database.connection import get_connection
    SUPABASE_AVAILABLE = True
except ImportError:
    SUPABASE_AVAILABLE = False
    logger.warning("Supabase connection not available")


bp = Blueprint('supabase_data', __name__)


def _get_cursor():
    """Get database cursor"""
    if not SUPABASE_AVAILABLE:
        return None
    conn = get_connection()
    return conn.cursor()


@bp.route('/api/supabase/alerts', methods=['GET'])
def get_supabase_alerts():
    """Get all alerts from Supabase database"""
    if not SUPABASE_AVAILABLE:
        return jsonify({'error': 'Supabase not configured', 'alerts': []}), 200
    
    try:
        limit = request.args.get('limit', 100, type=int)
        reviewed = request.args.get('reviewed')  # 'true', 'false', or None for all
        attack_type = request.args.get('attack_type')
        
        cur = _get_cursor()
        
        # Build query
        query = """
            SELECT id, attack_type, severity, confidence, 
                   source_ip, dest_ip, source_port, dest_port, protocol,
                   timestamp, flow_data, reviewed, notes
            FROM alerts
        """
        
        conditions = []
        params = []
        
        if reviewed is not None:
            conditions.append("reviewed = %s")
            params.append(reviewed.lower() == 'true')
        
        if attack_type:
            conditions.append("attack_type ILIKE %s")
            params.append(f"%{attack_type}%")
        
        if conditions:
            query += " WHERE " + " AND ".join(conditions)
        
        query += " ORDER BY timestamp DESC LIMIT %s"
        params.append(limit)
        
        cur.execute(query, params)
        rows = cur.fetchall()
        
        alerts = []
        for row in rows:
            # Parse flow_data JSON if present
            flow_data = None
            if row[10]:
                try:
                    flow_data = json.loads(row[10]) if isinstance(row[10], str) else row[10]
                except:
                    flow_data = row[10]
            
            alerts.append({
                'id': row[0],
                'attack_type': row[1],
                'severity': row[2],
                'confidence': row[3],
                'source_ip': row[4],
                'dest_ip': row[5],
                'source_port': row[6],
                'dest_port': row[7],
                'protocol': row[8],
                'timestamp': row[9].isoformat() if row[9] else None,
                'flow_data': flow_data,
                'reviewed': row[11],
                'notes': row[12]
            })
        
        return jsonify({
            'alerts': alerts,
            'count': len(alerts),
            'total': _get_total_count()
        })
        
    except Exception as e:
        logger.exception('Failed to fetch Supabase alerts')
        return jsonify({'error': str(e), 'alerts': []}), 500


@bp.route('/api/supabase/alerts/<int:alert_id>/review', methods=['POST'])
def review_alert(alert_id: int):
    """Mark an alert as reviewed (approved for training)"""
    if not SUPABASE_AVAILABLE:
        return jsonify({'error': 'Supabase not configured'}), 500
    
    try:
        data = request.get_json(force=True, silent=True) or {}
        reviewed = data.get('reviewed', True)
        notes = data.get('notes', '')
        
        cur = _get_cursor()
        cur.execute("""
            UPDATE alerts 
            SET reviewed = %s, notes = %s, reviewed_at = %s
            WHERE id = %s
            RETURNING id
        """, (reviewed, notes, datetime.now(IST), alert_id))
        
        result = cur.fetchone()
        if result:
            return jsonify({'success': True, 'id': alert_id})
        else:
            return jsonify({'error': 'Alert not found'}), 404
            
    except Exception as e:
        logger.exception('Failed to review alert')
        return jsonify({'error': str(e)}), 500


@bp.route('/api/supabase/stats', methods=['GET'])
def get_supabase_stats():
    """Get statistics about collected data"""
    if not SUPABASE_AVAILABLE:
        return jsonify({
            'total_alerts': 0,
            'reviewed': 0,
            'pending': 0,
            'by_attack_type': {},
            'by_severity': {},
            'unique_sources': 0
        })
    
    try:
        cur = _get_cursor()
        
        # Total alerts
        cur.execute("SELECT COUNT(*) FROM alerts")
        total = cur.fetchone()[0]
        
        # Reviewed vs pending
        cur.execute("SELECT COUNT(*) FROM alerts WHERE reviewed = true")
        reviewed = cur.fetchone()[0]
        
        # By attack type
        cur.execute("""
            SELECT attack_type, COUNT(*) as cnt 
            FROM alerts 
            GROUP BY attack_type 
            ORDER BY cnt DESC
        """)
        by_attack = {row[0]: row[1] for row in cur.fetchall()}
        
        # By severity
        cur.execute("""
            SELECT severity, COUNT(*) as cnt 
            FROM alerts 
            GROUP BY severity 
            ORDER BY cnt DESC
        """)
        by_severity = {row[0]: row[1] for row in cur.fetchall()}
        
        # Unique source IPs (unique clients)
        cur.execute("SELECT COUNT(DISTINCT source_ip) FROM alerts")
        unique_sources = cur.fetchone()[0]
        
        # Recent activity (last 24 hours)
        cur.execute("""
            SELECT COUNT(*) FROM alerts 
            WHERE timestamp > NOW() - INTERVAL '24 hours'
        """)
        recent_24h = cur.fetchone()[0]
        
        return jsonify({
            'total_alerts': total,
            'reviewed': reviewed,
            'pending': total - reviewed,
            'by_attack_type': by_attack,
            'by_severity': by_severity,
            'unique_sources': unique_sources,
            'recent_24h': recent_24h
        })
        
    except Exception as e:
        logger.exception('Failed to get stats')
        return jsonify({'error': str(e)}), 500


@bp.route('/api/supabase/export', methods=['GET'])
def export_dataset():
    """Export reviewed alerts as CSV for model retraining"""
    if not SUPABASE_AVAILABLE:
        return jsonify({'error': 'Supabase not configured'}), 500
    
    try:
        format_type = request.args.get('format', 'csv')
        only_reviewed = request.args.get('reviewed', 'true').lower() == 'true'
        
        cur = _get_cursor()
        
        query = """
            SELECT id, attack_type, severity, confidence, 
                   source_ip, dest_ip, source_port, dest_port, protocol,
                   timestamp, reviewed
            FROM alerts
        """
        
        if only_reviewed:
            query += " WHERE reviewed = true"
        
        query += " ORDER BY timestamp DESC"
        
        cur.execute(query)
        rows = cur.fetchall()
        
        if format_type == 'csv':
            # Generate CSV
            headers = ['id', 'attack_type', 'severity', 'confidence', 
                      'source_ip', 'dest_ip', 'source_port', 'dest_port', 
                      'protocol', 'timestamp', 'reviewed']
            
            csv_lines = [','.join(headers)]
            for row in rows:
                values = []
                for v in row:
                    if v is None:
                        values.append('')
                    elif isinstance(v, datetime):
                        values.append(v.isoformat())
                    else:
                        values.append(f'"{str(v).replace(chr(34), chr(34)+chr(34))}"')
                csv_lines.append(','.join(values))
            
            csv_content = '\n'.join(csv_lines)
            
            return Response(
                csv_content,
                mimetype='text/csv',
                headers={
                    'Content-Disposition': f'attachment; filename=hids_training_data_{datetime.now().strftime("%Y%m%d_%H%M%S")}.csv'
                }
            )
        else:
            # Return JSON
            return jsonify({'data': rows, 'count': len(rows)})
        
    except Exception as e:
        logger.exception('Failed to export data')
        return jsonify({'error': str(e)}), 500


def _get_total_count() -> int:
    """Get total alert count"""
    try:
        cur = _get_cursor()
        cur.execute("SELECT COUNT(*) FROM alerts")
        return cur.fetchone()[0]
    except:
        return 0
