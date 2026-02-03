"""
Analytics routes
"""
from flask import Blueprint, render_template, request, current_app
from ..client import HostAgentClient
import logging


bp = Blueprint('analytics', __name__, url_prefix='/analytics')
logger = logging.getLogger(__name__)


# Try to import database module for Supabase data
try:
    from database.connection import get_connection
    SUPABASE_AVAILABLE = True
except ImportError:
    SUPABASE_AVAILABLE = False


def _get_supabase_stats():
    """Get attack statistics from Supabase"""
    if not SUPABASE_AVAILABLE:
        return None
    
    try:
        conn = get_connection()
        cur = conn.cursor()
        
        # Get total confirmed attacks
        cur.execute("SELECT COUNT(*) FROM alerts")
        total = cur.fetchone()[0]
        
        # Get attack type breakdown
        cur.execute("""
            SELECT attack_type, COUNT(*) as count 
            FROM alerts 
            WHERE attack_type IS NOT NULL 
            GROUP BY attack_type 
            ORDER BY count DESC
        """)
        attack_counts = {row[0]: row[1] for row in cur.fetchall()}
        
        cur.close()
        
        return {
            'confirmed_attacks': total,
            'attack_classifications': attack_counts
        }
    except Exception as e:
        logger.error(f"Error getting Supabase stats: {e}")
        return None


@bp.route('/')
def analytics():
    """Analytics page"""
    try:
        client = HostAgentClient(current_app.config.get('HOST_AGENT_URL'))

        # Charts were removed from this page; keep requests lightweight.
        metrics = client.get_metrics()
        metrics_history = [metrics] if isinstance(metrics, dict) and not metrics.get('error') else []
        
        # Get statistics from IDS runtime
        statistics = client.get_statistics()
        
        # Merge with Supabase data if available (Supabase has persistent data)
        supabase_stats = _get_supabase_stats()
        if supabase_stats:
            # Ensure structure exists
            if not statistics:
                statistics = {}
            if 'detection' not in statistics:
                statistics['detection'] = {}
            
            # Use Supabase data (persistent) if it has more data than in-memory stats
            runtime_attacks = statistics.get('detection', {}).get('confirmed_attacks', 0)
            supabase_attacks = supabase_stats.get('confirmed_attacks', 0)
            
            if supabase_attacks >= runtime_attacks:
                statistics['detection']['confirmed_attacks'] = supabase_attacks
                statistics['detection']['attack_classifications'] = supabase_stats.get('attack_classifications', {})
        
        return render_template('analytics.html',
                             metrics_history=metrics_history,
                             statistics=statistics)
    except Exception as e:
        logger.error(f"Error in analytics: {e}")
        return render_template('analytics.html', error=str(e))
