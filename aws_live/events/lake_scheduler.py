"""
CloudTrail Lake Scheduler
"""
import boto3
import json
import logging
import os
from datetime import datetime, timedelta, timezone
from typing import Dict, Any, List, Optional

logger = logging.getLogger(__name__)

class LakeScheduler:
    def __init__(self, session: boto3.Session, sqs_url: str, lake_workgroup: str = 'CloudTrailLakeDefault'):
        self.session = session
        self.cloudtrail_lake = session.client('cloudtrail')
        self.sqs = session.client('sqs')
        self.sqs_url = sqs_url
        self.lake_workgroup = lake_workgroup
        self.queries = self._load_queries()

    def _load_queries(self) -> Dict[str, str]:
        """Load CloudTrail Lake queries"""
        return {
            "AC-2(2)-Temp-Emergency-Users": """
                SELECT userIdentity.accountId, requestParameters.userName AS user, t.value AS expires_on
                FROM cloudtrail, UNNEST(requestParameters.tags) t
                WHERE eventSource='iam.amazonaws.com' AND eventName='CreateUser'
                  AND t.key='expires_on'
                  AND from_iso8601_timestamp(t.value) < current_timestamp
                  AND eventTime > current_timestamp - INTERVAL '90' day
            """,
            "AC-6(10)-Privilege-Escalation": """
                SELECT eventTime, userIdentity.arn AS actor, eventName, requestParameters
                FROM cloudtrail
                WHERE eventSource='iam.amazonaws.com'
                  AND eventName IN ('CreatePolicy','AttachRolePolicy','PutRolePolicy','PassRole')
                  AND eventTime > current_timestamp - INTERVAL '30' day
                  AND userIdentity.arn NOT LIKE '%:role/Admin%'
                  AND userIdentity.arn NOT LIKE '%:role/SecOpsAdmin%'
                  AND userIdentity.arn NOT LIKE '%:role/PlatformAdmin%'
            """,
            "AC-2(9)-Root-Usage": """
                SELECT eventTime, sourceIPAddress, userAgent
                FROM cloudtrail
                WHERE userIdentity.type = 'Root'
                  AND eventTime > current_timestamp - INTERVAL '30' day
            """
        }

    def run_all_queries(self):
        """Run all CloudTrail Lake queries"""
        for control_id, query_sql in self.queries.items():
            logger.info(f"Running CloudTrail Lake query for control: {control_id}")
            try:
                query_execution_id = self._start_query(query_sql)
                if query_execution_id:
                    results = self._get_query_results(query_execution_id)
                    if results and results['status'] == 'SUCCEEDED':
                        signals = self._process_query_results(control_id, results['results'])
                        self._publish_signals_to_sqs(signals)
                    else:
                        logger.error(f"CloudTrail Lake query for {control_id} failed or timed out: {results.get('error', 'No error message')}")
            except Exception as e:
                logger.error(f"Failed to run CloudTrail Lake query for {control_id}: {e}")

    def _start_query(self, query_sql: str) -> Optional[str]:
        """Start a CloudTrail Lake query"""
        try:
            response = self.cloudtrail_lake.start_query(
                QueryStatement=query_sql,
                WorkGroup=self.lake_workgroup
            )
            return response.get('QueryId')
        except Exception as e:
            logger.error(f"Failed to start query: {e}")
            return None

    def _get_query_results(self, query_execution_id: str, max_wait: int = 300) -> Dict[str, Any]:
        """Get query results with timeout"""
        start_time = datetime.now(timezone.utc)
        
        while (datetime.now(timezone.utc) - start_time).seconds < max_wait:
            try:
                response = self.cloudtrail_lake.get_query_results(QueryId=query_execution_id)
                
                if response['QueryStatus'] == 'SUCCEEDED':
                    return {
                        'status': 'SUCCEEDED',
                        'results': response
                    }
                elif response['QueryStatus'] in ['FAILED', 'CANCELLED']:
                    return {
                        'status': 'FAILED',
                        'error': response.get('ErrorMessage', 'Query failed')
                    }
                
                # Wait before checking again
                import time
                time.sleep(5)
                
            except Exception as e:
                logger.error(f"Failed to get query results: {e}")
                return {
                    'status': 'FAILED',
                    'error': str(e)
                }
        
        return {
            'status': 'TIMEOUT',
            'error': f'Query timed out after {max_wait} seconds'
        }

    def _process_query_results(self, query_name: str, results: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Process query results and create signals"""
        signals = []
        
        try:
            # Extract results from the response
            result_rows = results.get('ResultSet', {}).get('Rows', [])
            
            for row in result_rows:
                signal = {
                    'control_id': query_name,
                    'event_type': 'lake_query_result',
                    'timestamp': datetime.now(timezone.utc).isoformat(),
                    'data': row,
                    'query_name': query_name
                }
                signals.append(signal)
            
            logger.info(f"Processed {len(signals)} results for {query_name}")
            
        except Exception as e:
            logger.error(f"Failed to process query results for {query_name}: {e}")
        
        return signals

    def _publish_signals_to_sqs(self, signals: List[Dict[str, Any]]):
        """Publish signals to SQS"""
        try:
            for signal in signals:
                self.sqs.send_message(
                    QueueUrl=self.sqs_url,
                    MessageBody=json.dumps(signal, default=str)
                )
            
            logger.info(f"Published {len(signals)} signals to SQS")
            
        except Exception as e:
            logger.error(f"Failed to publish signals to SQS: {e}")

def lambda_handler(event, context):
    """Lambda handler for CloudTrail Lake queries"""
    try:
        # Get configuration from environment
        sqs_url = os.getenv('AWS_LIVE_SQS_URL')
        lake_workgroup = os.getenv('LAKE_WORKGROUP', 'CloudTrailLakeDefault')
        
        if not sqs_url:
            raise ValueError("AWS_LIVE_SQS_URL environment variable is required")
        
        # Initialize scheduler
        session = boto3.Session()
        scheduler = LakeScheduler(session, sqs_url, lake_workgroup)
        
        # Run queries
        scheduler.run_all_queries()
        
        return {
            'statusCode': 200,
            'body': json.dumps({'message': 'CloudTrail Lake queries completed successfully'})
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
from datetime import datetime, timedelta, timezone
from typing import Dict, Any, List, Optional

logger = logging.getLogger(__name__)

class LakeScheduler:
    def __init__(self, session: boto3.Session, sqs_url: str, lake_workgroup: str = 'CloudTrailLakeDefault'):
        self.session = session
        self.cloudtrail_lake = session.client('cloudtrail')
        self.sqs = session.client('sqs')
        self.sqs_url = sqs_url
        self.lake_workgroup = lake_workgroup
        self.queries = self._load_queries()

    def _load_queries(self) -> Dict[str, str]:
        """Load CloudTrail Lake queries"""
        return {
            "AC-2(2)-Temp-Emergency-Users": """
                SELECT userIdentity.accountId, requestParameters.userName AS user, t.value AS expires_on
                FROM cloudtrail, UNNEST(requestParameters.tags) t
                WHERE eventSource='iam.amazonaws.com' AND eventName='CreateUser'
                  AND t.key='expires_on'
                  AND from_iso8601_timestamp(t.value) < current_timestamp
                  AND eventTime > current_timestamp - INTERVAL '90' day
            """,
            "AC-6(10)-Privilege-Escalation": """
                SELECT eventTime, userIdentity.arn AS actor, eventName, requestParameters
                FROM cloudtrail
                WHERE eventSource='iam.amazonaws.com'
                  AND eventName IN ('CreatePolicy','AttachRolePolicy','PutRolePolicy','PassRole')
                  AND eventTime > current_timestamp - INTERVAL '30' day
                  AND userIdentity.arn NOT LIKE '%:role/Admin%'
                  AND userIdentity.arn NOT LIKE '%:role/SecOpsAdmin%'
                  AND userIdentity.arn NOT LIKE '%:role/PlatformAdmin%'
            """,
            "AC-2(9)-Root-Usage": """
                SELECT eventTime, sourceIPAddress, userAgent
                FROM cloudtrail
                WHERE userIdentity.type = 'Root'
                  AND eventTime > current_timestamp - INTERVAL '30' day
            """
        }

    def run_all_queries(self):
        """Run all CloudTrail Lake queries"""
        for control_id, query_sql in self.queries.items():
            logger.info(f"Running CloudTrail Lake query for control: {control_id}")
            try:
                query_execution_id = self._start_query(query_sql)
                if query_execution_id:
                    results = self._get_query_results(query_execution_id)
                    if results and results['status'] == 'SUCCEEDED':
                        signals = self._process_query_results(control_id, results['results'])
                        self._publish_signals_to_sqs(signals)
                    else:
                        logger.error(f"CloudTrail Lake query for {control_id} failed or timed out: {results.get('error', 'No error message')}")
            except Exception as e:
                logger.error(f"Failed to run CloudTrail Lake query for {control_id}: {e}")

    def _start_query(self, query_sql: str) -> Optional[str]:
        """Start a CloudTrail Lake query"""
        try:
            response = self.cloudtrail_lake.start_query(
                QueryStatement=query_sql,
                WorkGroup=self.lake_workgroup
            )
            return response.get('QueryId')
        except Exception as e:
            logger.error(f"Failed to start query: {e}")
            return None

    def _get_query_results(self, query_execution_id: str, max_wait: int = 300) -> Dict[str, Any]:
        """Get query results with timeout"""
        start_time = datetime.now(timezone.utc)
        
        while (datetime.now(timezone.utc) - start_time).seconds < max_wait:
            try:
                response = self.cloudtrail_lake.get_query_results(QueryId=query_execution_id)
                
                if response['QueryStatus'] == 'SUCCEEDED':
                    return {
                        'status': 'SUCCEEDED',
                        'results': response
                    }
                elif response['QueryStatus'] in ['FAILED', 'CANCELLED']:
                    return {
                        'status': 'FAILED',
                        'error': response.get('ErrorMessage', 'Query failed')
                    }
                
                # Wait before checking again
                import time
                time.sleep(5)
                
            except Exception as e:
                logger.error(f"Failed to get query results: {e}")
                return {
                    'status': 'FAILED',
                    'error': str(e)
                }
        
        return {
            'status': 'TIMEOUT',
            'error': f'Query timed out after {max_wait} seconds'
        }

    def _process_query_results(self, query_name: str, results: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Process query results and create signals"""
        signals = []
        
        try:
            # Extract results from the response
            result_rows = results.get('ResultSet', {}).get('Rows', [])
            
            for row in result_rows:
                signal = {
                    'control_id': query_name,
                    'event_type': 'lake_query_result',
                    'timestamp': datetime.now(timezone.utc).isoformat(),
                    'data': row,
                    'query_name': query_name
                }
                signals.append(signal)
            
            logger.info(f"Processed {len(signals)} results for {query_name}")
            
        except Exception as e:
            logger.error(f"Failed to process query results for {query_name}: {e}")
        
        return signals

    def _publish_signals_to_sqs(self, signals: List[Dict[str, Any]]):
        """Publish signals to SQS"""
        try:
            for signal in signals:
                self.sqs.send_message(
                    QueueUrl=self.sqs_url,
                    MessageBody=json.dumps(signal, default=str)
                )
            
            logger.info(f"Published {len(signals)} signals to SQS")
            
        except Exception as e:
            logger.error(f"Failed to publish signals to SQS: {e}")

def lambda_handler(event, context):
    """Lambda handler for CloudTrail Lake queries"""
    try:
        # Get configuration from environment
        sqs_url = os.getenv('AWS_LIVE_SQS_URL')
        lake_workgroup = os.getenv('LAKE_WORKGROUP', 'CloudTrailLakeDefault')
        
        if not sqs_url:
            raise ValueError("AWS_LIVE_SQS_URL environment variable is required")
        
        # Initialize scheduler
        session = boto3.Session()
        scheduler = LakeScheduler(session, sqs_url, lake_workgroup)
        
        # Run queries
        scheduler.run_all_queries()
        
        return {
            'statusCode': 200,
            'body': json.dumps({'message': 'CloudTrail Lake queries completed successfully'})
        }
        
    except Exception as e:
        logger.error(f"Lambda handler failed: {e}")
        return {
            'statusCode': 500,
            'body': json.dumps({'error': str(e)})
        }







