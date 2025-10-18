#!/usr/bin/env python3
"""
AWS RDS PostgreSQL Setup Script
This script sets up the compliance database on your existing RDS instance.
"""

import psycopg2
import yaml
import sys

def setup_compliance_database(password):
    """Set up the compliance database and tables"""
    
    # RDS connection details
    host = "protecht-pg.cs5ymykeyj6h.us-east-1.rds.amazonaws.com"
    port = 5432
    user = "protecht"
    database = "compliance"
    
    print("🐘 Setting up compliance database on AWS RDS")
    print("=" * 50)
    print(f"Host: {host}")
    print(f"Port: {port}")
    print(f"User: {user}")
    print(f"Database: {database}")
    print()
    
    try:
        # First connect to postgres database to create compliance database
        print("🔌 Connecting to RDS...")
        conn = psycopg2.connect(
            host=host,
            port=port,
            user=user,
            password=password,
            database="postgres"
        )
        
        print("✅ Connected to RDS successfully!")
        
        with conn.cursor() as cur:
            # Check if compliance database exists
            cur.execute("SELECT 1 FROM pg_database WHERE datname = 'compliance';")
            if cur.fetchone():
                print("✅ Database 'compliance' already exists!")
            else:
                print("🔧 Creating 'compliance' database...")
                # Close the current connection and create a new one for database creation
                conn.close()
                
                # Connect for database creation
                conn = psycopg2.connect(
                    host=host,
                    port=port,
                    user=user,
                    password=password,
                    database="postgres"
                )
                
                # Set autocommit mode
                conn.autocommit = True
                
                with conn.cursor() as cur2:
                    cur2.execute("CREATE DATABASE compliance;")
                print("✅ Database 'compliance' created!")
                
                # Close and reconnect for table creation
                conn.close()
        
        conn.close()
        
        # Now connect to compliance database to create tables
        print("\n🔌 Connecting to compliance database...")
        conn = psycopg2.connect(
            host=host,
            port=port,
            user=user,
            password=password,
            database=database
        )
        
        with conn.cursor() as cur:
            # Create resources table
            print("📋 Creating resources table...")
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
            print("📋 Creating findings table...")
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
            print("📋 Creating evaluations table...")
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
            print("📋 Creating indexes...")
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
            print("✅ All tables and indexes created successfully!")
        
        conn.close()
        
        # Update configuration
        print("\n📝 Updating configuration...")
        connection_string = f"postgresql://{user}:{password}@{host}:{port}/{database}"
        
        with open('aws_live/config.yaml', 'r') as f:
            config = yaml.safe_load(f)
        
        config['database_url'] = connection_string
        
        with open('aws_live/config.yaml', 'w') as f:
            yaml.dump(config, f, default_flow_style=False)
        
        print("✅ Configuration updated successfully!")
        
        print(f"\n🎉 Setup complete!")
        print(f"Database: {database}")
        print(f"Host: {host}")
        print(f"Connection string: postgresql://{user}:***@{host}:{port}/{database}")
        
        return True
        
    except psycopg2.Error as e:
        print(f"❌ Database error: {e}")
        return False
    except Exception as e:
        print(f"❌ Error: {e}")
        return False

def main():
    print("AWS RDS PostgreSQL Setup for Compliance System")
    print("=" * 50)
    
    if len(sys.argv) != 2:
        print("Usage: python aws_live/setup_rds.py <password>")
        print("Example: python aws_live/setup_rds.py mypassword123")
        sys.exit(1)
    
    password = sys.argv[1]
    
    if setup_compliance_database(password):
        print("\n🚀 You can now run the compliance system:")
        print("python aws_live/cli.py --config aws_live/config.yaml")
    else:
        print("\n❌ Setup failed. Please check your password and try again.")

if __name__ == "__main__":
    main()
