"""
CloudTrail Lake Queries - Saved queries for custom control evaluation
"""
import boto3
import json
import logging
from datetime import datetime, timedelta
from typing import Dict, Any, List

logger = logging.getLogger(__name__)

class CloudTrailLakeQueries:
    def __init__(self, session: boto3.Session):
        self.session = session
        self.cloudtrail_lake = session.client('cloudtrail-lake')
        self.eventbridge = session.client('events')
    
    def create_saved_queries(self) -> Dict[str, str]:
        """
        Create saved queries for custom controls
        
        Returns:
            Dict mapping query names to query IDs
        """
        queries = {}
        
        # AC-2(2) Temp/Emergency users past expiry
        temp_user_query = """
        SELECT 
            userIdentity.userName as username,
            userIdentity.type as user_type,
            eventTime,
            eventName,
            sourceIPAddress,
            userAgent
        FROM cloudtrail_logs 
        WHERE eventTime >= '2024-01-01T00:00:00Z'
        AND userIdentity.type = 'IAMUser'
        AND eventName IN ('CreateUser', 'UpdateUser', 'AttachUserPolicy', 'DetachUserPolicy')
        AND userIdentity.userName LIKE '%temp%' OR userIdentity.userName LIKE '%emergency%'
        ORDER BY eventTime DESC
        """
        
        # AC-6(10) Privilege escalation attempts
        privilege_escalation_query = """
        SELECT 
            userIdentity.userName as username,
            userIdentity.type as user_type,
            eventTime,
            eventName,
            sourceIPAddress,
            userAgent,
            requestParameters
        FROM cloudtrail_logs 
        WHERE eventTime >= '2024-01-01T00:00:00Z'
        AND eventName IN ('CreatePolicy', 'AttachRolePolicy', 'DetachRolePolicy', 'PassRole')
        AND userIdentity.type = 'IAMUser'
        AND userIdentity.userName NOT LIKE '%admin%'
        AND userIdentity.userName NOT LIKE '%Admin%'
        ORDER BY eventTime DESC
        """
        
        # AC-2(9) Root usage & shared creds
        root_usage_query = """
        SELECT 
            userIdentity.type as user_type,
            eventTime,
            eventName,
            sourceIPAddress,
            userAgent,
            awsRegion
        FROM cloudtrail_logs 
        WHERE eventTime >= '2024-01-01T00:00:00Z'
        AND userIdentity.type = 'Root'
        AND eventName NOT IN ('AssumeRole', 'GetSessionToken')
        ORDER BY eventTime DESC
        """
        
        # Create queries
        query_definitions = [
            {
                'name': 'temp_user_expired_count',
                'description': 'AC-2(2) Temp/Emergency users past expiry',
                'sql': temp_user_query
            },
            {
                'name': 'privilege_escalation_attempts',
                'description': 'AC-6(10) Privilege escalation attempts',
                'sql': privilege_escalation_query
            },
            {
                'name': 'root_usage_and_shared_creds',
                'description': 'AC-2(9) Root usage & shared creds',
                'sql': root_usage_query
            }
        ]
        
        for query_def in query_definitions:
            try:
                response = self.cloudtrail_lake.create_saved_query(
                    QueryName=query_def['name'],
                    QueryDescription=query_def['description'],
                    QueryStatement=query_def['sql']
                )
                
                queries[query_def['name']] = response['QueryId']
                logger.info(f"Created saved query: {query_def['name']} -> {response['QueryId']}")
                
            except Exception as e:
                logger.error(f"Failed to create saved query {query_def['name']}: {e}")
        
        return queries
    
    def execute_query(self, query_name: str, max_results: int = 100) -> Dict[str, Any]:
        """
        Execute a saved query
        
        Args:
            query_name: Name of the saved query
            max_results: Maximum number of results to return
            
        Returns:
            Query results
        """
        try:
            response = self.cloudtrail_lake.get_query_results(
                QueryId=query_name,
                MaxResults=max_results
            )
            
            return {
                'QueryId': query_name,
                'QueryStatus': response.get('QueryStatus', 'UNKNOWN'),
                'Results': response.get('QueryResultRows', []),
                'ColumnNames': response.get('ColumnNames', []),
                'NextToken': response.get('NextToken')
            }
            
        except Exception as e:
            logger.error(f"Failed to execute query {query_name}: {e}")
            return {
                'QueryId': query_name,
                'QueryStatus': 'FAILED',
                'Results': [],
                'ColumnNames': [],
                'Error': str(e)
            }
    
    def create_scheduled_queries(self) -> Dict[str, str]:
        """
        Create EventBridge rules to run queries on schedule
        
        Returns:
            Dict mapping query names to rule ARNs
        """
        rules = {}
        
        # Create EventBridge rule for each query
        for query_name in ['temp_user_expired_count', 'privilege_escalation_attempts', 'root_usage_and_shared_creds']:
            rule_name = f"aws-live-{query_name}"
            
            try:
                # Create EventBridge rule
                response = self.eventbridge.put_rule(
                    Name=rule_name,
                    Description=f"Schedule for {query_name} query",
                    ScheduleExpression='rate(15 minutes)',
                    State='ENABLED'
                )
                
                rule_arn = response['RuleArn']
                rules[query_name] = rule_arn
                
                # Add target to send to SQS
                self.eventbridge.put_targets(
                    Rule=rule_name,
                    Targets=[
                        {
                            'Id': '1',
                            'Arn': 'arn:aws:sqs:us-east-1:123456789012:aws-live-events',  # Update with actual SQS ARN
                            'Input': json.dumps({
                                'query_name': query_name,
                                'timestamp': datetime.utcnow().isoformat(),
                                'source': 'cloudtrail_lake_scheduler'
                            })
                        }
                    ]
                )
                
                logger.info(f"Created scheduled rule: {rule_name} -> {rule_arn}")
                
            except Exception as e:
                logger.error(f"Failed to create scheduled rule for {query_name}: {e}")
        
        return rules
    
    def run_scheduled_query(self, query_name: str) -> Dict[str, Any]:
        """
        Run a scheduled query and publish results
        
        Args:
            query_name: Name of the query to run
            
        Returns:
            Query results
        """
        try:
            # Execute query
            results = self.execute_query(query_name)
            
            # Publish results to SQS
            sqs = self.session.client('sqs')
            queue_url = 'https://sqs.us-east-1.amazonaws.com/123456789012/aws-live-events'  # Update with actual URL
            
            message_body = {
                'source': 'cloudtrail_lake',
                'query_name': query_name,
                'results': results,
                'timestamp': datetime.utcnow().isoformat()
            }
            
            sqs.send_message(
                QueueUrl=queue_url,
                MessageBody=json.dumps(message_body)
            )
            
            logger.info(f"Published results for {query_name} to SQS")
            return results
            
        except Exception as e:
            logger.error(f"Failed to run scheduled query {query_name}: {e}")
            return {'error': str(e)}
    
    def cleanup_old_queries(self, days_old: int = 30):
        """
        Clean up old query results
        
        Args:
            days_old: Number of days old to consider for cleanup
        """
        try:
            cutoff_date = datetime.utcnow() - timedelta(days=days_old)
            
            # List all queries
            response = self.cloudtrail_lake.list_saved_queries()
            
            for query in response.get('SavedQueries', []):
                query_name = query['QueryName']
                created_time = query.get('CreatedTime', datetime.min)
                
                if created_time < cutoff_date:
                    try:
                        self.cloudtrail_lake.delete_saved_query(QueryId=query_name)
                        logger.info(f"Deleted old query: {query_name}")
                    except Exception as e:
                        logger.warning(f"Failed to delete old query {query_name}: {e}")
            
        except Exception as e:
            logger.error(f"Failed to cleanup old queries: {e}")

def main():
    """Main entry point for CloudTrail Lake setup"""
    import argparse
    
    parser = argparse.ArgumentParser(description='CloudTrail Lake Queries Setup')
    parser.add_argument('--action', choices=['create', 'execute', 'schedule', 'cleanup'], 
                       required=True, help='Action to perform')
    parser.add_argument('--query-name', help='Query name for execute action')
    parser.add_argument('--region', default='us-east-1', help='AWS region')
    
    args = parser.parse_args()
    
    # Configure logging
    logging.basicConfig(level=logging.INFO)
    
    # Create session
    session = boto3.Session(region_name=args.region)
    queries = CloudTrailLakeQueries(session)
    
    if args.action == 'create':
        queries.create_saved_queries()
    elif args.action == 'execute':
        if not args.query_name:
            print("Query name required for execute action")
            return
        results = queries.execute_query(args.query_name)
        print(json.dumps(results, indent=2, default=str))
    elif args.action == 'schedule':
        queries.create_scheduled_queries()
    elif args.action == 'cleanup':
        queries.cleanup_old_queries()

if __name__ == '__main__':
    main()

