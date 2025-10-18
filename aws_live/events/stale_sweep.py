"""
Stale Findings Sweep
"""
import boto3
import json
import logging
import os
import psycopg2
from datetime import datetime, timedelta, timezone
from typing import Dict, Any, List

logger = logging.getLogger(__name__)

class StaleSweep:
    def __init__(self, session: boto3.Session, db_url: str, sqs_url: str, stale_minutes: int = 1440):
        self.session = session
        self.state_storage = StateStorage(db_url)
        self.sqs = session.client('sqs')
        self.sqs_url = sqs_url
        self.stale_threshold = timedelta(minutes=stale_minutes)

    def find_stale_findings(self) -> List[Dict[str, Any]]:
        """Find findings that haven't been updated recently"""
        try:
            with psycopg2.connect(self.state_storage.connection_string) as conn:
                with conn.cursor() as cur:
                    # Find findings older than threshold
                    cutoff_time = datetime.now(timezone.utc) - self.stale_threshold
                    
                    cur.execute("""
                        SELECT control_id, resource_arn, resource_type, updated_at
                        FROM findings
                        WHERE updated_at < %s
                        ORDER BY updated_at ASC
                    """, (cutoff_time,))
                    
                    stale_findings = []
                    for row in cur.fetchall():
                        stale_findings.append({
                            'control_id': row[0],
                            'resource_arn': row[1],
                            'resource_type': row[2],
                            'updated_at': row[3]
                        })
                    
                    logger.info(f"Found {len(stale_findings)} stale findings")
                    return stale_findings
                    
        except Exception as e:
            logger.error(f"Failed to find stale findings: {e}")
            return []

    def trigger_re_evaluation(self, findings: List[Dict[str, Any]]):
        """Trigger re-evaluation of stale findings"""
        try:
            for finding in findings:
                # Create re-evaluation event
                event = {
                    'control_id': finding['control_id'],
                    'resource_arn': finding['resource_arn'],
                    'resource_type': finding['resource_type'],
                    'event_type': 'stale_finding_refresh',
                    'timestamp': datetime.now(timezone.utc).isoformat(),
                    'reason': 'stale_finding_sweep'
                }
                
                # Send to SQS
                self.sqs.send_message(
                    QueueUrl=self.sqs_url,
                    MessageBody=json.dumps(event, default=str)
                )
                
                logger.debug(f"Triggered re-evaluation for {finding['control_id']}/{finding['resource_arn']}")
            
            logger.info(f"Triggered re-evaluation for {len(findings)} stale findings")
            
        except Exception as e:
            logger.error(f"Failed to trigger re-evaluation: {e}")

    def run_sweep(self):
        """Run the stale findings sweep"""
        logger.info(f"Starting stale findings sweep (threshold: {self.stale_threshold})...")
        
        stale_findings = self.find_stale_findings()
        if stale_findings:
            logger.info(f"Found {len(stale_findings)} stale findings. Triggering re-evaluation.")
            self.trigger_re_evaluation(stale_findings)
        else:
            logger.info("No stale findings found.")
        
        logger.info("Stale findings sweep completed.")

def lambda_handler(event, context):
    """Lambda handler for stale findings sweep"""
    try:
        # Get configuration from environment
        db_url = os.getenv('DB_URL')
        sqs_url = os.getenv('AWS_LIVE_SQS_URL')
        stale_minutes = int(os.getenv('STALE_MINUTES', '1440'))
        
        if not db_url or not sqs_url:
            raise ValueError("DB_URL and AWS_LIVE_SQS_URL environment variables are required")
        
        # Initialize sweep
        session = boto3.Session()
        sweep = StaleSweep(session, db_url, sqs_url, stale_minutes)
        
        # Run sweep
        sweep.run_sweep()
        
        return {
            'statusCode': 200,
            'body': json.dumps({'message': 'Stale findings sweep completed successfully'})
        }
        
    except Exception as e:
        logger.error(f"Lambda handler failed: {e}")
        return {
            'statusCode': 500,
            'body': json.dumps({'error': str(e)})
        }
"""
import boto3
import json
import logging
import os
import psycopg2
from datetime import datetime, timedelta, timezone
from typing import Dict, Any, List

logger = logging.getLogger(__name__)

class StaleSweep:
    def __init__(self, session: boto3.Session, db_url: str, sqs_url: str, stale_minutes: int = 1440):
        self.session = session
        self.state_storage = StateStorage(db_url)
        self.sqs = session.client('sqs')
        self.sqs_url = sqs_url
        self.stale_threshold = timedelta(minutes=stale_minutes)

    def find_stale_findings(self) -> List[Dict[str, Any]]:
        """Find findings that haven't been updated recently"""
        try:
            with psycopg2.connect(self.state_storage.connection_string) as conn:
                with conn.cursor() as cur:
                    # Find findings older than threshold
                    cutoff_time = datetime.now(timezone.utc) - self.stale_threshold
                    
                    cur.execute("""
                        SELECT control_id, resource_arn, resource_type, updated_at
                        FROM findings
                        WHERE updated_at < %s
                        ORDER BY updated_at ASC
                    """, (cutoff_time,))
                    
                    stale_findings = []
                    for row in cur.fetchall():
                        stale_findings.append({
                            'control_id': row[0],
                            'resource_arn': row[1],
                            'resource_type': row[2],
                            'updated_at': row[3]
                        })
                    
                    logger.info(f"Found {len(stale_findings)} stale findings")
                    return stale_findings
                    
        except Exception as e:
            logger.error(f"Failed to find stale findings: {e}")
            return []

    def trigger_re_evaluation(self, findings: List[Dict[str, Any]]):
        """Trigger re-evaluation of stale findings"""
        try:
            for finding in findings:
                # Create re-evaluation event
                event = {
                    'control_id': finding['control_id'],
                    'resource_arn': finding['resource_arn'],
                    'resource_type': finding['resource_type'],
                    'event_type': 'stale_finding_refresh',
                    'timestamp': datetime.now(timezone.utc).isoformat(),
                    'reason': 'stale_finding_sweep'
                }
                
                # Send to SQS
                self.sqs.send_message(
                    QueueUrl=self.sqs_url,
                    MessageBody=json.dumps(event, default=str)
                )
                
                logger.debug(f"Triggered re-evaluation for {finding['control_id']}/{finding['resource_arn']}")
            
            logger.info(f"Triggered re-evaluation for {len(findings)} stale findings")
            
        except Exception as e:
            logger.error(f"Failed to trigger re-evaluation: {e}")

    def run_sweep(self):
        """Run the stale findings sweep"""
        logger.info(f"Starting stale findings sweep (threshold: {self.stale_threshold})...")
        
        stale_findings = self.find_stale_findings()
        if stale_findings:
            logger.info(f"Found {len(stale_findings)} stale findings. Triggering re-evaluation.")
            self.trigger_re_evaluation(stale_findings)
        else:
            logger.info("No stale findings found.")
        
        logger.info("Stale findings sweep completed.")

def lambda_handler(event, context):
    """Lambda handler for stale findings sweep"""
    try:
        # Get configuration from environment
        db_url = os.getenv('DB_URL')
        sqs_url = os.getenv('AWS_LIVE_SQS_URL')
        stale_minutes = int(os.getenv('STALE_MINUTES', '1440'))
        
        if not db_url or not sqs_url:
            raise ValueError("DB_URL and AWS_LIVE_SQS_URL environment variables are required")
        
        # Initialize sweep
        session = boto3.Session()
        sweep = StaleSweep(session, db_url, sqs_url, stale_minutes)
        
        # Run sweep
        sweep.run_sweep()
        
        return {
            'statusCode': 200,
            'body': json.dumps({'message': 'Stale findings sweep completed successfully'})
        }
        
    except Exception as e:
        logger.error(f"Lambda handler failed: {e}")
        return {
            'statusCode': 500,
            'body': json.dumps({'error': str(e)})
        }







