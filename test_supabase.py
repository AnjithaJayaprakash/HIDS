"""Test Supabase connection and table creation"""
from database.connection import get_connection, test_connection

print("Testing Supabase connection...")
if test_connection():
    print("✅ Connection successful!")
    
    conn = get_connection()
    cur = conn.cursor()
    
    # Check existing tables
    cur.execute("""
        SELECT table_name FROM information_schema.tables 
        WHERE table_schema = 'public'
    """)
    tables = cur.fetchall()
    print(f"\n📋 Tables in database: {[t[0] for t in tables]}")
    
    # Check alerts table structure
    cur.execute("""
        SELECT column_name, data_type FROM information_schema.columns 
        WHERE table_name = 'alerts' AND table_schema = 'public'
    """)
    columns = cur.fetchall()
    if columns:
        print(f"\n📊 Alerts table columns:")
        for col in columns:
            print(f"   - {col[0]}: {col[1]}")
    
    # Count alerts
    cur.execute("SELECT COUNT(*) FROM alerts")
    count = cur.fetchone()[0]
    print(f"\n🚨 Total alerts in database: {count}")
    
else:
    print("❌ Connection failed!")
