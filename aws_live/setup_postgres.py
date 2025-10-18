#!/usr/bin/env python3
"""
PostgreSQL Setup Script for AWS Compliance System
This script helps you configure and test your PostgreSQL connection.
"""

import psycopg2
import yaml
import sys
from urllib.parse import urlparse

def test_connection(database_url):
    """Test PostgreSQL connection"""
    try:
        conn = psycopg2.connect(database_url)
        with conn.cursor() as cur:
            cur.execute("SELECT version();")
            version = cur.fetchone()
            print(f"✅ Connected to PostgreSQL: {version[0]}")
        conn.close()
        return True
    except Exception as e:
        print(f"❌ Connection failed: {e}")
        return False

def setup_database(database_url):
    """Set up the compliance database tables"""
    try:
        conn = psycopg2.connect(database_url)
        with conn.cursor() as cur:
            # Create resources table
            cur.execute("""
                CREATE TABLE IF NOT EXISTS resources (
                    id SERIAL PRIMARY KEY,
                    arn VARCHAR(500) UNIQUE NOT NULL,
                    resource_type VARCHAR(100) NOT NULL,
                    region VARCHAR(50) NOT NULL,
                    account_id VARCHAR(20) NOT NULL,
                    configuration JSONB,
                    tags JSONB,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
            """)
            
            # Create findings table
            cur.execute("""
                CREATE TABLE IF NOT EXISTS findings (
                    id SERIAL PRIMARY KEY,
                    control_id VARCHAR(100) NOT NULL,
                    resource_arn VARCHAR(500) NOT NULL,
                    resource_type VARCHAR(100) NOT NULL,
                    status VARCHAR(20) NOT NULL,
                    evidence JSONB,
                    error_message TEXT,
                    evidence_ref TEXT,
                    evidence_sha256 VARCHAR(64),
                    status_reason TEXT,
                    status_detail TEXT,
                    evaluated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
            """)
            
            # Create evaluations table
            cur.execute("""
                CREATE TABLE IF NOT EXISTS evaluations (
                    id SERIAL PRIMARY KEY,
                    evaluation_id VARCHAR(100) UNIQUE NOT NULL,
                    status VARCHAR(20) NOT NULL,
                    total_controls INTEGER DEFAULT 0,
                    passed_controls INTEGER DEFAULT 0,
                    failed_controls INTEGER DEFAULT 0,
                    unknown_controls INTEGER DEFAULT 0,
                    started_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    completed_at TIMESTAMP,
                    error_message TEXT
                )
            """)
            
            # Create indexes
            cur.execute("""
                CREATE INDEX IF NOT EXISTS idx_resources_arn ON resources(arn);
                CREATE INDEX IF NOT EXISTS idx_resources_type ON resources(resource_type);
                CREATE INDEX IF NOT EXISTS idx_resources_region ON resources(region);
                CREATE INDEX IF NOT EXISTS idx_findings_control_id ON findings(control_id);
                CREATE INDEX IF NOT EXISTS idx_findings_resource_arn ON findings(resource_arn);
                CREATE INDEX IF NOT EXISTS idx_findings_status ON findings(status);
                CREATE INDEX IF NOT EXISTS idx_findings_evaluated_at ON findings(evaluated_at);
            """)
            
            conn.commit()
            print("✅ Database tables created successfully")
        conn.close()
        return True
    except Exception as e:
        print(f"❌ Database setup failed: {e}")
        return False

def update_config(database_url):
    """Update the config.yaml file with the database URL"""
    try:
        with open('aws_live/config.yaml', 'r') as f:
            config = yaml.safe_load(f)
        
        config['database_url'] = database_url
        
        with open('aws_live/config.yaml', 'w') as f:
            yaml.dump(config, f, default_flow_style=False)
        
        print("✅ Configuration updated successfully")
        return True
    except Exception as e:
        print(f"❌ Configuration update failed: {e}")
        return False

def main():
    print("🐘 PostgreSQL Setup for AWS Compliance System")
    print("=" * 50)
    
    # Get database URL from user
    print("\nPlease provide your PostgreSQL connection details:")
    print("Format: postgresql://username:password@host:port/database")
    print("Example: postgresql://myuser:mypass@my-rds-endpoint.region.rds.amazonaws.com:5432/compliance")
    
    database_url = input("\nDatabase URL: ").strip()
    
    if not database_url:
        print("❌ No database URL provided")
        sys.exit(1)
    
    # Test connection
    print(f"\n🔍 Testing connection to: {database_url.split('@')[1] if '@' in database_url else database_url}")
    if not test_connection(database_url):
        print("❌ Please check your connection details and try again")
        sys.exit(1)
    
    # Set up database
    print("\n🏗️ Setting up database tables...")
    if not setup_database(database_url):
        print("❌ Database setup failed")
        sys.exit(1)
    
    # Update configuration
    print("\n📝 Updating configuration...")
    if not update_config(database_url):
        print("❌ Configuration update failed")
        sys.exit(1)
    
    print("\n🎉 PostgreSQL setup completed successfully!")
    print("\nYou can now run the compliance system with:")
    print("python aws_live/cli.py --config aws_live/config.yaml")

if __name__ == "__main__":
    main()


