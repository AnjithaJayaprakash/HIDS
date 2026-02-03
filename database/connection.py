"""
Database connection module for Supabase PostgreSQL
"""
import os
import logging
from pathlib import Path
from typing import Optional
import psycopg2
from psycopg2.extras import RealDictCursor
from dotenv import load_dotenv

# Load environment variables
env_path = Path(__file__).parent.parent / '.env'
load_dotenv(env_path)

logger = logging.getLogger(__name__)

# Connection pool (simple implementation)
_connection: Optional[psycopg2.extensions.connection] = None


def get_connection_params() -> dict:
    """Get database connection parameters from environment"""
    # Try DATABASE_URL first
    database_url = os.getenv('DATABASE_URL')
    if database_url:
        # Parse the URL
        # Format: postgresql://user:password@host:port/dbname
        import urllib.parse
        parsed = urllib.parse.urlparse(database_url)
        return {
            'user': parsed.username,
            'password': parsed.password,
            'host': parsed.hostname,
            'port': parsed.port or 5432,
            'dbname': parsed.path.lstrip('/')
        }
    
    # Fall back to individual parameters
    return {
        'user': os.getenv('DB_USER', 'postgres'),
        'password': os.getenv('DB_PASSWORD', ''),
        'host': os.getenv('DB_HOST', 'localhost'),
        'port': int(os.getenv('DB_PORT', '5432')),
        'dbname': os.getenv('DB_NAME', 'postgres')
    }


# Track if tables have been initialized
_tables_initialized = False


def get_connection() -> psycopg2.extensions.connection:
    """Get database connection (creates new one if needed)"""
    global _connection, _tables_initialized
    
    if _connection is None or _connection.closed:
        params = get_connection_params()
        try:
            _connection = psycopg2.connect(**params)
            _connection.autocommit = True
            logger.info("Database connection established")
            
            # Auto-initialize tables on first connection
            if not _tables_initialized:
                try:
                    _init_tables_internal(_connection)
                    _tables_initialized = True
                except Exception as e:
                    logger.warning(f"Table initialization warning: {e}")
                    
        except Exception as e:
            logger.error(f"Failed to connect to database: {e}")
            raise
    
    return _connection


def _init_tables_internal(conn):
    """Internal table initialization (called automatically on first connection)"""
    cursor = conn.cursor()
    
    # Create users table
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id SERIAL PRIMARY KEY,
            username VARCHAR(100) UNIQUE NOT NULL,
            email VARCHAR(255) UNIQUE NOT NULL,
            password_hash VARCHAR(255) NOT NULL,
            role VARCHAR(20) DEFAULT 'client' CHECK (role IN ('admin', 'client')),
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            last_login TIMESTAMP,
            is_active BOOLEAN DEFAULT TRUE
        )
    """)
    
    # Create alerts table (for storing attack data from all clients)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS alerts (
            id SERIAL PRIMARY KEY,
            user_id INTEGER REFERENCES users(id),
            attack_type VARCHAR(100) NOT NULL,
            severity VARCHAR(50),
            confidence FLOAT,
            source_ip VARCHAR(50),
            dest_ip VARCHAR(50),
            source_port INTEGER,
            dest_port INTEGER,
            protocol VARCHAR(20),
            timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            flow_data JSONB,
            reviewed BOOLEAN DEFAULT FALSE,
            reviewed_by INTEGER REFERENCES users(id),
            reviewed_at TIMESTAMP,
            notes TEXT
        )
    """)
    
    # Create sessions table for tracking user sessions
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS sessions (
            id SERIAL PRIMARY KEY,
            user_id INTEGER REFERENCES users(id),
            session_token VARCHAR(255) UNIQUE NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            expires_at TIMESTAMP,
            ip_address VARCHAR(50)
        )
    """)
    
    # Create indexes
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_alerts_timestamp ON alerts(timestamp)")
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_alerts_reviewed ON alerts(reviewed)")
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_users_role ON users(role)")
    
    conn.commit()
    logger.info("Database tables initialized automatically")


def close_connection():
    """Close the database connection"""
    global _connection
    if _connection and not _connection.closed:
        _connection.close()
        _connection = None
        logger.info("Database connection closed")


def init_db():
    """Initialize database tables"""
    conn = get_connection()
    cursor = conn.cursor()
    
    # Create users table
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id SERIAL PRIMARY KEY,
            username VARCHAR(100) UNIQUE NOT NULL,
            email VARCHAR(255) UNIQUE NOT NULL,
            password_hash VARCHAR(255) NOT NULL,
            role VARCHAR(20) DEFAULT 'client' CHECK (role IN ('admin', 'client')),
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            last_login TIMESTAMP,
            is_active BOOLEAN DEFAULT TRUE
        )
    """)
    
    # Create alerts table (for storing attack data)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS alerts (
            id SERIAL PRIMARY KEY,
            user_id INTEGER REFERENCES users(id),
            attack_type VARCHAR(100) NOT NULL,
            severity VARCHAR(50),
            confidence FLOAT,
            source_ip VARCHAR(50),
            dest_ip VARCHAR(50),
            source_port INTEGER,
            dest_port INTEGER,
            protocol VARCHAR(20),
            timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            flow_data JSONB,
            reviewed BOOLEAN DEFAULT FALSE,
            reviewed_by INTEGER REFERENCES users(id),
            reviewed_at TIMESTAMP,
            notes TEXT
        )
    """)
    
    # Create sessions table for tracking user sessions
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS sessions (
            id SERIAL PRIMARY KEY,
            user_id INTEGER REFERENCES users(id),
            session_token VARCHAR(255) UNIQUE NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            expires_at TIMESTAMP,
            ip_address VARCHAR(50)
        )
    """)
    
    # Create indexes
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_alerts_timestamp ON alerts(timestamp)")
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_alerts_user ON alerts(user_id)")
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_alerts_reviewed ON alerts(reviewed)")
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_users_role ON users(role)")
    
    conn.commit()
    logger.info("Database tables initialized")


def test_connection() -> bool:
    """Test database connection"""
    try:
        conn = get_connection()
        cursor = conn.cursor()
        cursor.execute("SELECT NOW();")
        result = cursor.fetchone()
        logger.info(f"Database connection test successful. Server time: {result[0]}")
        return True
    except Exception as e:
        logger.error(f"Database connection test failed: {e}")
        return False
