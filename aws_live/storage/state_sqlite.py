"""
State Storage - Handles SQLite upserts for resources and findings
"""
import json
import sqlite3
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
            with sqlite3.connect(self.connection_string) as conn:
                cur = conn.cursor()
                
                # Create resources table
                cur.execute("""
                    CREATE TABLE IF NOT EXISTS resources (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        arn TEXT UNIQUE NOT NULL,
                        resource_type TEXT NOT NULL,
                        region TEXT NOT NULL,
                        account_id TEXT NOT NULL,
                        configuration TEXT,
                        tags TEXT,
                        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                        updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                    )
                """)
                
                # Create findings table with new schema
                cur.execute("""
                    CREATE TABLE IF NOT EXISTS findings_new (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        control_id TEXT NOT NULL,
                        resource_arn TEXT NOT NULL,
                        resource_type TEXT NOT NULL,
                        status TEXT NOT NULL CHECK (status IN ('PASS', 'FAIL', 'UNKNOWN')),
                        evidence TEXT,
                        error_message TEXT,
                        evidence_ref TEXT,
                        evidence_sha256 TEXT,
                        status_reason TEXT,
                        status_detail TEXT,
                        evaluated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                        updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                        UNIQUE(control_id, resource_arn)
                    )
                """)
                
                # Check if findings table exists and what schema it has
                cur.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='findings'")
                if cur.fetchone():
                    # Check if old table has the old schema
                    cur.execute("PRAGMA table_info(findings)")
                    columns = [row[1] for row in cur.fetchall()]
                    
                    if 'evidence_head' in columns and 'resource_arn' not in columns:
                        logger.info("Migrating from old findings schema to new schema...")
                        # Migrate from old schema to new schema
                        cur.execute("""
                            INSERT OR IGNORE INTO findings_new 
                            (control_id, resource_arn, resource_type, status, evidence, error_message, 
                             evidence_ref, evidence_sha256, status_reason, status_detail, evaluated_at, created_at, updated_at)
                            SELECT 
                                control_id,
                                arn as resource_arn,
                                'unknown' as resource_type,
                                status,
                                '{}' as evidence,
                                reason as error_message,
                                evidence_head as evidence_ref,
                                NULL as evidence_sha256,
                                NULL as status_reason,
                                NULL as status_detail,
                                last_seen as evaluated_at,
                                first_seen as created_at,
                                last_seen as updated_at
                            FROM findings
                        """)
                        
                        # Drop old table and rename new one
                        cur.execute("DROP TABLE findings")
                        cur.execute("ALTER TABLE findings_new RENAME TO findings")
                        logger.info("Migration completed successfully")
                    else:
                        # Table already has new schema, drop the new table
                        cur.execute("DROP TABLE findings_new")
                        logger.info("Findings table already has new schema")
                else:
                    # No existing table, rename new table
                    cur.execute("ALTER TABLE findings_new RENAME TO findings")
                    logger.info("Created new findings table")
                
                # Create evidence_index table for tracking evidence metadata
                cur.execute("""
                    CREATE TABLE IF NOT EXISTS evidence_index (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        s3_key TEXT UNIQUE NOT NULL,
                        sha256 TEXT NOT NULL,
                        api_name TEXT NOT NULL,
                        request_id TEXT NOT NULL,
                        account_id TEXT NOT NULL,
                        region TEXT NOT NULL,
                        collected_at TIMESTAMP NOT NULL,
                        control_id TEXT,
                        resource_type TEXT,
                        resource_arn TEXT,
                        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                    )
                """)
                
                # Create indexes
                cur.execute("CREATE INDEX IF NOT EXISTS idx_resources_arn ON resources(arn)")
                cur.execute("CREATE INDEX IF NOT EXISTS idx_resources_type ON resources(resource_type)")
                cur.execute("CREATE INDEX IF NOT EXISTS idx_findings_control_arn ON findings(control_id, resource_arn)")
                cur.execute("CREATE INDEX IF NOT EXISTS idx_findings_status ON findings(status)")
                cur.execute("CREATE INDEX IF NOT EXISTS idx_evidence_index_s3_key ON evidence_index(s3_key)")
                
                conn.commit()
                logger.info("Database initialized successfully.")
                return True
                
        except Exception as e:
            logger.error(f"Failed to initialize database: {e}")
            return False

    def upsert_resource(self, arn: str, resource_type: str, region: str, account_id: str, 
                       configuration: Dict[str, Any], tags: Dict[str, str] = None) -> bool:
        """Upsert a resource record"""
        try:
            with sqlite3.connect(self.connection_string) as conn:
                cur = conn.cursor()
                cur.execute("""
                    INSERT OR REPLACE INTO resources 
                    (arn, resource_type, region, account_id, configuration, tags, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                """, (
                    arn,
                    resource_type,
                    region,
                    account_id,
                    json.dumps(configuration, default=str),
                    json.dumps(tags or {}, default=str),
                    datetime.utcnow().isoformat()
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
        """Upsert a finding record"""
        try:
            with sqlite3.connect(self.connection_string) as conn:
                cur = conn.cursor()
                cur.execute("""
                    INSERT OR REPLACE INTO findings 
                    (control_id, resource_arn, resource_type, status, evidence, error_message, 
                     evidence_ref, evidence_sha256, status_reason, status_detail, evaluated_at, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
                    datetime.utcnow().isoformat(),
                    datetime.utcnow().isoformat()
                ))
                conn.commit()
                return True
                
        except Exception as e:
            logger.error(f"Failed to upsert finding {control_id}/{resource_arn}: {e}")
            return False

    def get_findings_by_status(self, status: str) -> List[Dict[str, Any]]:
        """Get findings by status"""
        try:
            with sqlite3.connect(self.connection_string) as conn:
                conn.row_factory = sqlite3.Row
                cur = conn.cursor()
                cur.execute("SELECT * FROM findings WHERE status = ?", (status,))
                return [dict(row) for row in cur.fetchall()]
                
        except Exception as e:
            logger.error(f"Failed to get findings by status {status}: {e}")
            return []

    def get_stale_findings(self, stale_threshold_minutes: int) -> List[Dict[str, Any]]:
        """Get findings that haven't been updated recently"""
        try:
            with sqlite3.connect(self.connection_string) as conn:
                conn.row_factory = sqlite3.Row
                cur = conn.cursor()
                
                # Calculate cutoff time
                cutoff_time = datetime.utcnow().replace(microsecond=0)
                cutoff_time = cutoff_time.replace(minute=cutoff_time.minute - stale_threshold_minutes)
                cutoff_iso = cutoff_time.isoformat()
                
                cur.execute("""
                    SELECT * FROM findings 
                    WHERE updated_at < ? 
                    ORDER BY updated_at ASC
                """, (cutoff_iso,))
                
                return [dict(row) for row in cur.fetchall()]
                
        except Exception as e:
            logger.error(f"Failed to get stale findings: {e}")
            return []

    def get_evidence_by_s3_key(self, s3_key: str) -> Optional[Dict[str, Any]]:
        """Get evidence metadata by S3 key"""
        try:
            with sqlite3.connect(self.connection_string) as conn:
                conn.row_factory = sqlite3.Row
                cur = conn.cursor()
                cur.execute("SELECT * FROM evidence_index WHERE s3_key = ?", (s3_key,))
                row = cur.fetchone()
                return dict(row) if row else None
                
        except Exception as e:
            logger.error(f"Failed to get evidence by S3 key {s3_key}: {e}")
            return None

    def upsert_evidence_index(self, s3_key: str, sha256: str, api_name: str, request_id: str,
                             account_id: str, region: str, collected_at: str,
                             control_id: str = None, resource_type: str = None, 
                             resource_arn: str = None) -> bool:
        """Upsert evidence index record"""
        try:
            with sqlite3.connect(self.connection_string) as conn:
                cur = conn.cursor()
                cur.execute("""
                    INSERT OR REPLACE INTO evidence_index 
                    (s3_key, sha256, api_name, request_id, account_id, region, collected_at,
                     control_id, resource_type, resource_arn)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """, (
                    s3_key, sha256, api_name, request_id, account_id, region, collected_at,
                    control_id, resource_type, resource_arn
                ))
                conn.commit()
                return True
                
        except Exception as e:
            logger.error(f"Failed to upsert evidence index {s3_key}: {e}")
            return False

    def get_database_stats(self) -> Dict[str, Any]:
        """Get database statistics"""
        try:
            with sqlite3.connect(self.connection_string) as conn:
                cur = conn.cursor()
                
                # Get table counts
                cur.execute("SELECT COUNT(*) FROM resources")
                resource_count = cur.fetchone()[0]
                
                cur.execute("SELECT COUNT(*) FROM findings")
                finding_count = cur.fetchone()[0]
                
                cur.execute("SELECT COUNT(*) FROM evidence_index")
                evidence_count = cur.fetchone()[0]
                
                # Get status breakdown
                cur.execute("SELECT status, COUNT(*) FROM findings GROUP BY status")
                status_breakdown = dict(cur.fetchall())
                
                return {
                    'resources': resource_count,
                    'findings': finding_count,
                    'evidence_index': evidence_count,
                    'status_breakdown': status_breakdown
                }
                
        except Exception as e:
            logger.error(f"Failed to get database stats: {e}")
            return {}
    
    def get_findings_summary(self) -> Dict[str, Any]:
        """Get summary of findings by status and control"""
        try:
            conn = sqlite3.connect(self.db_path)
            with conn:
                cur = conn.cursor()
                
                # Get counts by status
                cur.execute("""
                    SELECT status, COUNT(*) as count 
                    FROM findings 
                    GROUP BY status
                """)
                status_counts = {row[0]: row[1] for row in cur.fetchall()}
                
                # Get counts by control
                cur.execute("""
                    SELECT control_id, status, COUNT(*) as count 
                    FROM findings 
                    GROUP BY control_id, status
                    ORDER BY control_id
                """)
                control_counts = {}
                for row in cur.fetchall():
                    control_id, status, count = row
                    if control_id not in control_counts:
                        control_counts[control_id] = {}
                    control_counts[control_id][status] = count
                
                return {
                    'status_counts': status_counts,
                    'control_counts': control_counts,
                    'total_findings': sum(status_counts.values())
                }
        except Exception as e:
            logger.error(f"Failed to get findings summary: {e}")
            return {'status_counts': {}, 'control_counts': {}, 'total_findings': 0}

class StateStorage:
    def __init__(self, connection_string: str):
        self.connection_string = connection_string
        self.db_path = connection_string  # Add db_path attribute
        self._init_database()
    
    def _init_database(self):
        """Initialize database tables"""
        try:
            with sqlite3.connect(self.connection_string) as conn:
                cur = conn.cursor()
                
                # Create resources table
                cur.execute("""
                    CREATE TABLE IF NOT EXISTS resources (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        arn TEXT UNIQUE NOT NULL,
                        resource_type TEXT NOT NULL,
                        region TEXT NOT NULL,
                        account_id TEXT NOT NULL,
                        configuration TEXT,
                        tags TEXT,
                        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                        updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                    )
                """)
                
                # Create findings table with new schema
                cur.execute("""
                    CREATE TABLE IF NOT EXISTS findings_new (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        control_id TEXT NOT NULL,
                        resource_arn TEXT NOT NULL,
                        resource_type TEXT NOT NULL,
                        status TEXT NOT NULL CHECK (status IN ('PASS', 'FAIL', 'UNKNOWN')),
                        evidence TEXT,
                        error_message TEXT,
                        evidence_ref TEXT,
                        evidence_sha256 TEXT,
                        status_reason TEXT,
                        status_detail TEXT,
                        evaluated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                        updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                        UNIQUE(control_id, resource_arn)
                    )
                """)
                
                # Check if findings table exists and what schema it has
                cur.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='findings'")
                if cur.fetchone():
                    # Check if old table has the old schema
                    cur.execute("PRAGMA table_info(findings)")
                    columns = [row[1] for row in cur.fetchall()]
                    
                    if 'evidence_head' in columns and 'resource_arn' not in columns:
                        logger.info("Migrating from old findings schema to new schema...")
                        # Migrate from old schema to new schema
                        cur.execute("""
                            INSERT OR IGNORE INTO findings_new 
                            (control_id, resource_arn, resource_type, status, evidence, error_message, 
                             evidence_ref, evidence_sha256, status_reason, status_detail, evaluated_at, created_at, updated_at)
                            SELECT 
                                control_id,
                                arn as resource_arn,
                                'unknown' as resource_type,
                                status,
                                '{}' as evidence,
                                reason as error_message,
                                evidence_head as evidence_ref,
                                NULL as evidence_sha256,
                                NULL as status_reason,
                                NULL as status_detail,
                                last_seen as evaluated_at,
                                first_seen as created_at,
                                last_seen as updated_at
                            FROM findings
                        """)
                        
                        # Drop old table and rename new one
                        cur.execute("DROP TABLE findings")
                        cur.execute("ALTER TABLE findings_new RENAME TO findings")
                        logger.info("Migration completed successfully")
                    else:
                        # Table already has new schema, drop the new table
                        cur.execute("DROP TABLE findings_new")
                        logger.info("Findings table already has new schema")
                else:
                    # No existing table, rename new table
                    cur.execute("ALTER TABLE findings_new RENAME TO findings")
                    logger.info("Created new findings table")
                
                # Create evidence_index table for tracking evidence metadata
                cur.execute("""
                    CREATE TABLE IF NOT EXISTS evidence_index (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        s3_key TEXT UNIQUE NOT NULL,
                        sha256 TEXT NOT NULL,
                        api_name TEXT NOT NULL,
                        request_id TEXT NOT NULL,
                        account_id TEXT NOT NULL,
                        region TEXT NOT NULL,
                        collected_at TIMESTAMP NOT NULL,
                        control_id TEXT,
                        resource_type TEXT,
                        resource_arn TEXT,
                        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                    )
                """)
                
                # Create indexes
                cur.execute("CREATE INDEX IF NOT EXISTS idx_resources_arn ON resources(arn)")
                cur.execute("CREATE INDEX IF NOT EXISTS idx_resources_type ON resources(resource_type)")
                cur.execute("CREATE INDEX IF NOT EXISTS idx_findings_control_arn ON findings(control_id, resource_arn)")
                cur.execute("CREATE INDEX IF NOT EXISTS idx_findings_status ON findings(status)")
                cur.execute("CREATE INDEX IF NOT EXISTS idx_evidence_index_s3_key ON evidence_index(s3_key)")
                
                conn.commit()
                logger.info("Database initialized successfully.")
                return True
                
        except Exception as e:
            logger.error(f"Failed to initialize database: {e}")
            return False

    def upsert_resource(self, arn: str, resource_type: str, region: str, account_id: str, 
                       configuration: Dict[str, Any], tags: Dict[str, str] = None) -> bool:
        """Upsert a resource record"""
        try:
            with sqlite3.connect(self.connection_string) as conn:
                cur = conn.cursor()
                cur.execute("""
                    INSERT OR REPLACE INTO resources 
                    (arn, resource_type, region, account_id, configuration, tags, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                """, (
                    arn,
                    resource_type,
                    region,
                    account_id,
                    json.dumps(configuration, default=str),
                    json.dumps(tags or {}, default=str),
                    datetime.utcnow().isoformat()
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
        """Upsert a finding record"""
        try:
            with sqlite3.connect(self.connection_string) as conn:
                cur = conn.cursor()
                cur.execute("""
                    INSERT OR REPLACE INTO findings 
                    (control_id, resource_arn, resource_type, status, evidence, error_message, 
                     evidence_ref, evidence_sha256, status_reason, status_detail, evaluated_at, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
                    datetime.utcnow().isoformat(),
                    datetime.utcnow().isoformat()
                ))
                conn.commit()
                return True
                
        except Exception as e:
            logger.error(f"Failed to upsert finding {control_id}/{resource_arn}: {e}")
            return False

    def get_findings_by_status(self, status: str) -> List[Dict[str, Any]]:
        """Get findings by status"""
        try:
            with sqlite3.connect(self.connection_string) as conn:
                conn.row_factory = sqlite3.Row
                cur = conn.cursor()
                cur.execute("SELECT * FROM findings WHERE status = ?", (status,))
                return [dict(row) for row in cur.fetchall()]
                
        except Exception as e:
            logger.error(f"Failed to get findings by status {status}: {e}")
            return []

    def get_stale_findings(self, stale_threshold_minutes: int) -> List[Dict[str, Any]]:
        """Get findings that haven't been updated recently"""
        try:
            with sqlite3.connect(self.connection_string) as conn:
                conn.row_factory = sqlite3.Row
                cur = conn.cursor()
                
                # Calculate cutoff time
                cutoff_time = datetime.utcnow().replace(microsecond=0)
                cutoff_time = cutoff_time.replace(minute=cutoff_time.minute - stale_threshold_minutes)
                cutoff_iso = cutoff_time.isoformat()
                
                cur.execute("""
                    SELECT * FROM findings 
                    WHERE updated_at < ? 
                    ORDER BY updated_at ASC
                """, (cutoff_iso,))
                
                return [dict(row) for row in cur.fetchall()]
                
        except Exception as e:
            logger.error(f"Failed to get stale findings: {e}")
            return []

    def get_evidence_by_s3_key(self, s3_key: str) -> Optional[Dict[str, Any]]:
        """Get evidence metadata by S3 key"""
        try:
            with sqlite3.connect(self.connection_string) as conn:
                conn.row_factory = sqlite3.Row
                cur = conn.cursor()
                cur.execute("SELECT * FROM evidence_index WHERE s3_key = ?", (s3_key,))
                row = cur.fetchone()
                return dict(row) if row else None
                
        except Exception as e:
            logger.error(f"Failed to get evidence by S3 key {s3_key}: {e}")
            return None

    def upsert_evidence_index(self, s3_key: str, sha256: str, api_name: str, request_id: str,
                             account_id: str, region: str, collected_at: str,
                             control_id: str = None, resource_type: str = None, 
                             resource_arn: str = None) -> bool:
        """Upsert evidence index record"""
        try:
            with sqlite3.connect(self.connection_string) as conn:
                cur = conn.cursor()
                cur.execute("""
                    INSERT OR REPLACE INTO evidence_index 
                    (s3_key, sha256, api_name, request_id, account_id, region, collected_at,
                     control_id, resource_type, resource_arn)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """, (
                    s3_key, sha256, api_name, request_id, account_id, region, collected_at,
                    control_id, resource_type, resource_arn
                ))
                conn.commit()
                return True
                
        except Exception as e:
            logger.error(f"Failed to upsert evidence index {s3_key}: {e}")
            return False

    def get_database_stats(self) -> Dict[str, Any]:
        """Get database statistics"""
        try:
            with sqlite3.connect(self.connection_string) as conn:
                cur = conn.cursor()
                
                # Get table counts
                cur.execute("SELECT COUNT(*) FROM resources")
                resource_count = cur.fetchone()[0]
                
                cur.execute("SELECT COUNT(*) FROM findings")
                finding_count = cur.fetchone()[0]
                
                cur.execute("SELECT COUNT(*) FROM evidence_index")
                evidence_count = cur.fetchone()[0]
                
                # Get status breakdown
                cur.execute("SELECT status, COUNT(*) FROM findings GROUP BY status")
                status_breakdown = dict(cur.fetchall())
                
                return {
                    'resources': resource_count,
                    'findings': finding_count,
                    'evidence_index': evidence_count,
                    'status_breakdown': status_breakdown
                }
                
        except Exception as e:
            logger.error(f"Failed to get database stats: {e}")
            return {}
    
    def get_findings_summary(self) -> Dict[str, Any]:
        """Get summary of findings by status and control"""
        try:
            conn = sqlite3.connect(self.db_path)
            with conn:
                cur = conn.cursor()
                
                # Get counts by status
                cur.execute("""
                    SELECT status, COUNT(*) as count 
                    FROM findings 
                    GROUP BY status
                """)
                status_counts = {row[0]: row[1] for row in cur.fetchall()}
                
                # Get counts by control
                cur.execute("""
                    SELECT control_id, status, COUNT(*) as count 
                    FROM findings 
                    GROUP BY control_id, status
                    ORDER BY control_id
                """)
                control_counts = {}
                for row in cur.fetchall():
                    control_id, status, count = row
                    if control_id not in control_counts:
                        control_counts[control_id] = {}
                    control_counts[control_id][status] = count
                
                return {
                    'status_counts': status_counts,
                    'control_counts': control_counts,
                    'total_findings': sum(status_counts.values())
                }
        except Exception as e:
            logger.error(f"Failed to get findings summary: {e}")
            return {'status_counts': {}, 'control_counts': {}, 'total_findings': 0}







