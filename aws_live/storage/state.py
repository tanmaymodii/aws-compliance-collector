"""
State Storage - Handles PostgreSQL upserts for resources and findings
"""
import json
import psycopg2
from datetime import datetime
from typing import Dict, Any, Optional, List
import logging

logger = logging.getLogger(__name__)

class StateStorage:
    def __init__(self, connection_string: str):
        self.connection_string = connection_string
        self._init_database()
    
    def _init_database(self):
        """Initialize database tables"""
        try:
            with psycopg2.connect(self.connection_string) as conn:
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
                            status VARCHAR(20) NOT NULL CHECK (status IN ('PASS', 'FAIL', 'UNKNOWN')),
                            evidence JSONB,
                            error_message TEXT,
                            evidence_ref VARCHAR(1000),
                            evidence_sha256 VARCHAR(64),
                            status_reason VARCHAR(100),
                            status_detail TEXT,
                            evaluated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                            updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                            UNIQUE(control_id, resource_arn)
                        )
                    """)
                    
                    # Add evidence_ref column if it doesn't exist (for existing tables)
                    cur.execute("""
                        ALTER TABLE findings 
                        ADD COLUMN IF NOT EXISTS evidence_ref VARCHAR(1000)
                    """)
                    
                    # Add evidence_sha256 column if it doesn't exist
                    cur.execute("""
                        ALTER TABLE findings 
                        ADD COLUMN IF NOT EXISTS evidence_sha256 VARCHAR(64)
                    """)
                    
                    # Add status tracking columns if they don't exist
                    cur.execute("""
                        ALTER TABLE findings 
                        ADD COLUMN IF NOT EXISTS status_reason VARCHAR(100)
                    """)
                    
                    cur.execute("""
                        ALTER TABLE findings 
                        ADD COLUMN IF NOT EXISTS status_detail TEXT
                    """)
                    
                    # Create evidence_index table for tracking evidence metadata
                    cur.execute("""
                        CREATE TABLE IF NOT EXISTS evidence_index (
                            id SERIAL PRIMARY KEY,
                            s3_key VARCHAR(1000) UNIQUE NOT NULL,
                            sha256 VARCHAR(64) NOT NULL,
                            api_name VARCHAR(100) NOT NULL,
                            request_id VARCHAR(100) NOT NULL,
                            account_id VARCHAR(20) NOT NULL,
                            region VARCHAR(50) NOT NULL,
                            collected_at TIMESTAMP NOT NULL,
                            control_id VARCHAR(100),
                            resource_type VARCHAR(100),
                            resource_arn VARCHAR(500),
                            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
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
                    logger.info("Database tables initialized successfully")
                    
        except Exception as e:
            logger.error(f"Failed to initialize database: {e}")
            raise
    
    def upsert_resource(self, arn: str, resource_type: str, region: str, 
                       account_id: str, configuration: Dict[str, Any], 
                       tags: Optional[Dict[str, str]] = None) -> bool:
        """
        Upsert a resource record
        
        Args:
            arn: Resource ARN
            resource_type: Type of resource
            region: AWS region
            account_id: AWS account ID
            configuration: Resource configuration
            tags: Resource tags
            
        Returns:
            True if successful
        """
        try:
            with psycopg2.connect(self.connection_string) as conn:
                with conn.cursor() as cur:
                    cur.execute("""
                        INSERT INTO resources (arn, resource_type, region, account_id, configuration, tags, updated_at)
                        VALUES (%s, %s, %s, %s, %s, %s, %s)
                        ON CONFLICT (arn) 
                        DO UPDATE SET
                            resource_type = EXCLUDED.resource_type,
                            region = EXCLUDED.region,
                            account_id = EXCLUDED.account_id,
                            configuration = EXCLUDED.configuration,
                            tags = EXCLUDED.tags,
                            updated_at = EXCLUDED.updated_at
                    """, (
                        arn,
                        resource_type,
                        region,
                        account_id,
                        json.dumps(configuration, default=str),
                        json.dumps(tags or {}, default=str),
                        datetime.utcnow()
                    ))
                    conn.commit()
                    return True
                    
        except Exception as e:
            logger.error(f"Failed to upsert resource {arn}: {e}")
            return False
    
    def upsert_finding(self, control_id: str, resource_arn: str, resource_type: str,
                      status: str, evidence: Optional[Dict[str, Any]] = None,
                      error_message: Optional[str] = None, evidence_ref: Optional[str] = None,
                      evidence_sha256: Optional[str] = None, status_reason: Optional[str] = None,
                      status_detail: Optional[str] = None) -> bool:
        """
        Upsert a finding record
        
        Args:
            control_id: Control ID
            resource_arn: Resource ARN
            resource_type: Resource type
            status: Finding status (PASS, FAIL, UNKNOWN)
            evidence: Evidence data
            error_message: Error message if any
            evidence_ref: S3 key reference to evidence blob
            evidence_sha256: SHA256 hash of evidence blob
            status_reason: Reason for status (e.g., 'evidence_link_invalid')
            status_detail: Detailed status information
            
        Returns:
            True if successful
        """
        try:
            with psycopg2.connect(self.connection_string) as conn:
                with conn.cursor() as cur:
                    cur.execute("""
                        INSERT INTO findings (control_id, resource_arn, resource_type, status, evidence, error_message, 
                                            evidence_ref, evidence_sha256, status_reason, status_detail, evaluated_at, updated_at)
                        VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                        ON CONFLICT (control_id, resource_arn)
                        DO UPDATE SET
                            resource_type = EXCLUDED.resource_type,
                            status = EXCLUDED.status,
                            evidence = EXCLUDED.evidence,
                            error_message = EXCLUDED.error_message,
                            evidence_ref = EXCLUDED.evidence_ref,
                            evidence_sha256 = EXCLUDED.evidence_sha256,
                            status_reason = EXCLUDED.status_reason,
                            status_detail = EXCLUDED.status_detail,
                            evaluated_at = EXCLUDED.evaluated_at,
                            updated_at = EXCLUDED.updated_at
                    """, (
                        control_id,
                        resource_arn,
                        resource_type,
                        status,
                        json.dumps(evidence or {}, default=str),
                        error_message,
                        evidence_ref,
                        evidence_sha256,
                        status_reason,
                        status_detail,
                        datetime.utcnow(),
                        datetime.utcnow()
                    ))
                    conn.commit()
                    return True
                    
        except Exception as e:
            logger.error(f"Failed to upsert finding {control_id}/{resource_arn}: {e}")
            return False
    
    def get_findings_summary(self) -> Dict[str, Any]:
        """
        Get summary of findings by status and control
        
        Returns:
            Summary statistics
        """
        try:
            with psycopg2.connect(self.connection_string) as conn:
                with conn.cursor(cursor_factory=RealDictCursor) as cur:
                    # By status
                    cur.execute("""
                        SELECT status, COUNT(*) as count
                        FROM findings
                        GROUP BY status
                    """)
                    by_status = {row['status']: row['count'] for row in cur.fetchall()}
                    
                    # By control
                    cur.execute("""
                        SELECT control_id, status, COUNT(*) as count
                        FROM findings
                        GROUP BY control_id, status
                        ORDER BY control_id, status
                    """)
                    by_control = {}
                    for row in cur.fetchall():
                        control_id = row['control_id']
                        if control_id not in by_control:
                            by_control[control_id] = {}
                        by_control[control_id][row['status']] = row['count']
                    
                    # Total resources
                    cur.execute("SELECT COUNT(*) as total FROM resources")
                    total_resources = cur.fetchone()['total']
                    
                    # Total findings
                    cur.execute("SELECT COUNT(*) as total FROM findings")
                    total_findings = cur.fetchone()['total']
                    
                    return {
                        "by_status": by_status,
                        "by_control": by_control,
                        "total_resources": total_resources,
                        "total_findings": total_findings,
                        "generated_at": datetime.utcnow().isoformat()
                    }
                    
        except Exception as e:
            logger.error(f"Failed to get findings summary: {e}")
            return {}
    
    def get_resources_by_type(self, resource_type: str) -> List[Dict[str, Any]]:
        """
        Get resources by type
        
        Args:
            resource_type: Resource type to filter by
            
        Returns:
            List of resources
        """
        try:
            with psycopg2.connect(self.connection_string) as conn:
                with conn.cursor(cursor_factory=RealDictCursor) as cur:
                    cur.execute("""
                        SELECT arn, resource_type, region, account_id, configuration, tags, created_at, updated_at
                        FROM resources
                        WHERE resource_type = %s
                        ORDER BY updated_at DESC
                    """, (resource_type,))
                    
                    return [dict(row) for row in cur.fetchall()]
                    
        except Exception as e:
            logger.error(f"Failed to get resources by type {resource_type}: {e}")
            return []
    
    def get_findings_by_control(self, control_id: str) -> List[Dict[str, Any]]:
        """
        Get findings by control ID
        
        Args:
            control_id: Control ID to filter by
            
        Returns:
            List of findings
        """
        try:
            with psycopg2.connect(self.connection_string) as conn:
                with conn.cursor(cursor_factory=RealDictCursor) as cur:
                    cur.execute("""
                        SELECT control_id, resource_arn, resource_type, status, evidence, error_message, evaluated_at
                        FROM findings
                        WHERE control_id = %s
                        ORDER BY evaluated_at DESC
                    """, (control_id,))
                    
                    return [dict(row) for row in cur.fetchall()]
                    
        except Exception as e:
            logger.error(f"Failed to get findings by control {control_id}: {e}")
            return []

    def get_findings_summary(self) -> Dict[str, Any]:
        """Get summary of findings by status and control"""
        try:
            with psycopg2.connect(self.connection_string) as conn:
                with conn.cursor() as cur:
                    # Get status counts
                    cur.execute("""
                        SELECT status, COUNT(*) as count
                        FROM findings
                        GROUP BY status
                    """)
                    status_counts = {row[0]: row[1] for row in cur.fetchall()}
                    
                    # Get control counts
                    cur.execute("""
                        SELECT control_id, COUNT(*) as count
                        FROM findings
                        GROUP BY control_id
                    """)
                    control_counts = {row[0]: row[1] for row in cur.fetchall()}
                    
                    return {
                        'status_counts': status_counts,
                        'control_counts': control_counts,
                        'total_findings': sum(status_counts.values())
                    }
                    
        except Exception as e:
            logger.error(f"Failed to get findings summary: {e}")
            return {}
    
    def get_resources_by_type(self, resource_type: str) -> List[Dict[str, Any]]:
        """
        Get resources by type
        
        Args:
            resource_type: Resource type to filter by
            
        Returns:
            List of resources
        """
        try:
            with psycopg2.connect(self.connection_string) as conn:
                with conn.cursor(cursor_factory=RealDictCursor) as cur:
                    cur.execute("""
                        SELECT arn, resource_type, region, account_id, configuration, tags, created_at, updated_at
                        FROM resources
                        WHERE resource_type = %s
                        ORDER BY updated_at DESC
                    """, (resource_type,))
                    
                    return [dict(row) for row in cur.fetchall()]
                    
        except Exception as e:
            logger.error(f"Failed to get resources by type {resource_type}: {e}")
            return []
    
    def get_findings_by_control(self, control_id: str) -> List[Dict[str, Any]]:
        """
        Get findings by control ID
        
        Args:
            control_id: Control ID to filter by
            
        Returns:
            List of findings
        """
        try:
            with psycopg2.connect(self.connection_string) as conn:
                with conn.cursor(cursor_factory=RealDictCursor) as cur:
                    cur.execute("""
                        SELECT control_id, resource_arn, resource_type, status, evidence, error_message, evaluated_at
                        FROM findings
                        WHERE control_id = %s
                        ORDER BY evaluated_at DESC
                    """, (control_id,))
                    
                    return [dict(row) for row in cur.fetchall()]
                    
        except Exception as e:
            logger.error(f"Failed to get findings by control {control_id}: {e}")
            return []


