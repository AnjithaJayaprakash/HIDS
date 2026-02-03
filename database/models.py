"""
Database models and CRUD operations
"""
import hashlib
import secrets
import logging
from datetime import datetime, timedelta
from typing import Optional, List, Dict, Any
from .connection import get_connection

logger = logging.getLogger(__name__)


class User:
    """User model for authentication"""
    
    @staticmethod
    def hash_password(password: str) -> str:
        """Hash password using SHA-256 with salt"""
        salt = secrets.token_hex(16)
        hash_obj = hashlib.sha256((password + salt).encode())
        return f"{salt}:{hash_obj.hexdigest()}"
    
    @staticmethod
    def verify_password(password: str, password_hash: str) -> bool:
        """Verify password against hash"""
        try:
            salt, stored_hash = password_hash.split(':')
            hash_obj = hashlib.sha256((password + salt).encode())
            return hash_obj.hexdigest() == stored_hash
        except Exception:
            return False
    
    @staticmethod
    def create(username: str, email: str, password: str, role: str = 'client') -> Optional[int]:
        """Create a new user"""
        conn = get_connection()
        cursor = conn.cursor()
        
        password_hash = User.hash_password(password)
        
        try:
            cursor.execute("""
                INSERT INTO users (username, email, password_hash, role)
                VALUES (%s, %s, %s, %s)
                RETURNING id
            """, (username, email, password_hash, role))
            
            result = cursor.fetchone()
            conn.commit()
            logger.info(f"User created: {username} ({role})")
            return result[0]
        except Exception as e:
            logger.error(f"Failed to create user: {e}")
            return None
    
    @staticmethod
    def get_by_username(username: str) -> Optional[Dict]:
        """Get user by username"""
        conn = get_connection()
        cursor = conn.cursor()
        
        cursor.execute("""
            SELECT id, username, email, password_hash, role, created_at, last_login, is_active
            FROM users WHERE username = %s
        """, (username,))
        
        row = cursor.fetchone()
        if row:
            return {
                'id': row[0],
                'username': row[1],
                'email': row[2],
                'password_hash': row[3],
                'role': row[4],
                'created_at': row[5],
                'last_login': row[6],
                'is_active': row[7]
            }
        return None
    
    @staticmethod
    def get_by_email(email: str) -> Optional[Dict]:
        """Get user by email"""
        conn = get_connection()
        cursor = conn.cursor()
        
        cursor.execute("""
            SELECT id, username, email, password_hash, role, created_at, last_login, is_active
            FROM users WHERE email = %s
        """, (email,))
        
        row = cursor.fetchone()
        if row:
            return {
                'id': row[0],
                'username': row[1],
                'email': row[2],
                'password_hash': row[3],
                'role': row[4],
                'created_at': row[5],
                'last_login': row[6],
                'is_active': row[7]
            }
        return None
    
    @staticmethod
    def get_by_id(user_id: int) -> Optional[Dict]:
        """Get user by ID"""
        conn = get_connection()
        cursor = conn.cursor()
        
        cursor.execute("""
            SELECT id, username, email, role, created_at, last_login, is_active
            FROM users WHERE id = %s
        """, (user_id,))
        
        row = cursor.fetchone()
        if row:
            return {
                'id': row[0],
                'username': row[1],
                'email': row[2],
                'role': row[3],
                'created_at': row[4],
                'last_login': row[5],
                'is_active': row[6]
            }
        return None
    
    @staticmethod
    def authenticate(username: str, password: str) -> Optional[Dict]:
        """Authenticate user and return user data if successful"""
        user = User.get_by_username(username)
        if not user:
            user = User.get_by_email(username)  # Allow login with email
        
        if user and user['is_active'] and User.verify_password(password, user['password_hash']):
            # Update last login
            conn = get_connection()
            cursor = conn.cursor()
            cursor.execute("""
                UPDATE users SET last_login = CURRENT_TIMESTAMP WHERE id = %s
            """, (user['id'],))
            conn.commit()
            
            del user['password_hash']  # Don't return password hash
            return user
        return None
    
    @staticmethod
    def get_all_users() -> List[Dict]:
        """Get all users (admin only)"""
        conn = get_connection()
        cursor = conn.cursor()
        
        cursor.execute("""
            SELECT id, username, email, role, created_at, last_login, is_active
            FROM users ORDER BY created_at DESC
        """)
        
        users = []
        for row in cursor.fetchall():
            users.append({
                'id': row[0],
                'username': row[1],
                'email': row[2],
                'role': row[3],
                'created_at': row[4],
                'last_login': row[5],
                'is_active': row[6]
            })
        return users


class Alert:
    """Alert model for storing attack data"""
    
    @staticmethod
    def create(
        attack_type: str,
        severity: str,
        confidence: float,
        source_ip: str,
        dest_ip: str,
        source_port: int,
        dest_port: int,
        protocol: str,
        flow_data: Dict = None,
        user_id: int = None
    ) -> Optional[int]:
        """Create a new alert"""
        conn = get_connection()
        cursor = conn.cursor()
        
        try:
            import json
            cursor.execute("""
                INSERT INTO alerts (
                    user_id, attack_type, severity, confidence,
                    source_ip, dest_ip, source_port, dest_port, protocol, flow_data
                )
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                RETURNING id
            """, (
                user_id, attack_type, severity, confidence,
                source_ip, dest_ip, source_port, dest_port, protocol,
                json.dumps(flow_data) if flow_data else None
            ))
            
            result = cursor.fetchone()
            conn.commit()
            logger.info(f"Alert created: {attack_type} ({severity})")
            return result[0]
        except Exception as e:
            logger.error(f"Failed to create alert: {e}")
            return None
    
    @staticmethod
    def get_all(limit: int = 100, reviewed: bool = None) -> List[Dict]:
        """Get all alerts with optional filtering"""
        conn = get_connection()
        cursor = conn.cursor()
        
        query = """
            SELECT a.id, a.attack_type, a.severity, a.confidence,
                   a.source_ip, a.dest_ip, a.source_port, a.dest_port,
                   a.protocol, a.timestamp, a.reviewed, a.notes,
                   u.username as user_name
            FROM alerts a
            LEFT JOIN users u ON a.user_id = u.id
        """
        
        params = []
        if reviewed is not None:
            query += " WHERE a.reviewed = %s"
            params.append(reviewed)
        
        query += " ORDER BY a.timestamp DESC LIMIT %s"
        params.append(limit)
        
        cursor.execute(query, params)
        
        alerts = []
        for row in cursor.fetchall():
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
                'reviewed': row[10],
                'notes': row[11],
                'user_name': row[12]
            })
        return alerts
    
    @staticmethod
    def get_by_id(alert_id: int) -> Optional[Dict]:
        """Get alert by ID"""
        conn = get_connection()
        cursor = conn.cursor()
        
        cursor.execute("""
            SELECT a.*, u.username as user_name
            FROM alerts a
            LEFT JOIN users u ON a.user_id = u.id
            WHERE a.id = %s
        """, (alert_id,))
        
        row = cursor.fetchone()
        if row:
            return {
                'id': row[0],
                'user_id': row[1],
                'attack_type': row[2],
                'severity': row[3],
                'confidence': row[4],
                'source_ip': row[5],
                'dest_ip': row[6],
                'source_port': row[7],
                'dest_port': row[8],
                'protocol': row[9],
                'timestamp': row[10].isoformat() if row[10] else None,
                'flow_data': row[11],
                'reviewed': row[12],
                'reviewed_by': row[13],
                'reviewed_at': row[14].isoformat() if row[14] else None,
                'notes': row[15],
                'user_name': row[16] if len(row) > 16 else None
            }
        return None
    
    @staticmethod
    def mark_reviewed(alert_id: int, reviewed_by: int, notes: str = None) -> bool:
        """Mark alert as reviewed"""
        conn = get_connection()
        cursor = conn.cursor()
        
        try:
            cursor.execute("""
                UPDATE alerts
                SET reviewed = TRUE, reviewed_by = %s, reviewed_at = CURRENT_TIMESTAMP, notes = %s
                WHERE id = %s
            """, (reviewed_by, notes, alert_id))
            conn.commit()
            return True
        except Exception as e:
            logger.error(f"Failed to mark alert as reviewed: {e}")
            return False
    
    @staticmethod
    def get_stats() -> Dict:
        """Get alert statistics"""
        conn = get_connection()
        cursor = conn.cursor()
        
        cursor.execute("""
            SELECT 
                COUNT(*) as total,
                COUNT(*) FILTER (WHERE reviewed = FALSE) as pending,
                COUNT(*) FILTER (WHERE reviewed = TRUE) as reviewed,
                COUNT(DISTINCT attack_type) as attack_types
            FROM alerts
        """)
        
        row = cursor.fetchone()
        return {
            'total': row[0],
            'pending': row[1],
            'reviewed': row[2],
            'attack_types': row[3]
        }
