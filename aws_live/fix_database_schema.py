#!/usr/bin/env python3
"""
Fix PostgreSQL database schema for compliance system
"""

import psycopg2
import logging

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

def fix_database_schema():
    """Fix the database schema by adding missing constraints"""
    
    connection_string = "postgresql://protecht:ProtechtCompliance2024!@protecht-pg.cs5ymykeyj6h.us-east-1.rds.amazonaws.com:5432/compliance"
    
    try:
        with psycopg2.connect(connection_string) as conn:
            with conn.cursor() as cur:
                print("🔧 Fixing database schema...")
                
                # Check if unique constraint exists on findings table
                cur.execute("""
                    SELECT constraint_name 
                    FROM information_schema.table_constraints 
                    WHERE table_name = 'findings' 
                    AND constraint_type = 'UNIQUE'
                    AND constraint_name LIKE '%control_id%'
                """)
                
                existing_constraints = cur.fetchall()
                print(f"📊 Found {len(existing_constraints)} existing unique constraints on findings table")
                
                if not existing_constraints:
                    print("➕ Adding unique constraint on (control_id, resource_arn)...")
                    cur.execute("""
                        ALTER TABLE findings 
                        ADD CONSTRAINT findings_control_resource_unique 
                        UNIQUE (control_id, resource_arn)
                    """)
                    print("✅ Added unique constraint successfully")
                else:
                    print("ℹ️  Unique constraint already exists")
                
                # Check if unique constraint exists on resources table
                cur.execute("""
                    SELECT constraint_name 
                    FROM information_schema.table_constraints 
                    WHERE table_name = 'resources' 
                    AND constraint_type = 'UNIQUE'
                    AND constraint_name LIKE '%arn%'
                """)
                
                existing_resource_constraints = cur.fetchall()
                print(f"📊 Found {len(existing_resource_constraints)} existing unique constraints on resources table")
                
                if not existing_resource_constraints:
                    print("➕ Adding unique constraint on arn...")
                    cur.execute("""
                        ALTER TABLE resources 
                        ADD CONSTRAINT resources_arn_unique 
                        UNIQUE (arn)
                    """)
                    print("✅ Added unique constraint on arn successfully")
                else:
                    print("ℹ️  Unique constraint on arn already exists")
                
                # Create indexes for better performance
                print("📈 Creating performance indexes...")
                
                indexes = [
                    ("CREATE INDEX IF NOT EXISTS idx_findings_control_id ON findings(control_id)", "control_id"),
                    ("CREATE INDEX IF NOT EXISTS idx_findings_status ON findings(status)", "status"),
                    ("CREATE INDEX IF NOT EXISTS idx_findings_evaluated_at ON findings(evaluated_at)", "evaluated_at"),
                    ("CREATE INDEX IF NOT EXISTS idx_resources_type ON resources(resource_type)", "resource_type"),
                    ("CREATE INDEX IF NOT EXISTS idx_resources_region ON resources(region)", "region"),
                    ("CREATE INDEX IF NOT EXISTS idx_resources_account ON resources(account_id)", "account_id")
                ]
                
                for index_sql, index_name in indexes:
                    try:
                        cur.execute(index_sql)
                        print(f"✅ Created index: {index_name}")
                    except Exception as e:
                        print(f"ℹ️  Index {index_name}: {e}")
                
                # Check table sizes
                cur.execute("SELECT COUNT(*) FROM findings")
                findings_count = cur.fetchone()[0]
                print(f"📊 Current findings count: {findings_count}")
                
                cur.execute("SELECT COUNT(*) FROM resources")
                resources_count = cur.fetchone()[0]
                print(f"📊 Current resources count: {resources_count}")
                
                print("✅ Database schema fixed successfully!")
                
    except Exception as e:
        print(f"❌ Error fixing database schema: {e}")
        raise

if __name__ == "__main__":
    fix_database_schema()


