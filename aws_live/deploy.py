"""
Deployment Script for AWS Live Compliance Phase 2
"""
import argparse
import boto3
import yaml
import json
import time
import logging
from datetime import datetime
from typing import Dict, Any

logger = logging.getLogger(__name__)

class Phase2Deployer:
    def __init__(self, config: Dict[str, Any]):
        self.config = config
        self.session = boto3.Session(
            region_name=config.get('region', 'us-east-1'),
            profile_name=config.get('profile')
        )
        self.cloudformation = self.session.client('cloudformation')
        self.sqs = self.session.client('sqs')
        self.eventbridge = self.session.client('events')
        self.cloudtrail_lake = self.session.client('cloudtrail-lake')
    
    def deploy_infrastructure(self) -> Dict[str, Any]:
        """Deploy CloudFormation stack for EventBridge + SQS"""
        try:
            stack_name = f"aws-live-compliance-{self.config.get('environment', 'dev')}"
            
            # Read CloudFormation template
            with open('iac/eventbridge-sqs.yaml', 'r') as f:
                template_body = f.read()
            
            # Deploy stack
            response = self.cloudformation.create_stack(
                StackName=stack_name,
                TemplateBody=template_body,
                Parameters=[
                    {
                        'ParameterKey': 'Environment',
                        'ParameterValue': self.config.get('environment', 'dev')
                    },
                    {
                        'ParameterKey': 'EvidenceBucket',
                        'ParameterValue': self.config['evidence_bucket']
                    },
                    {
                        'ParameterKey': 'DatabaseUrl',
                        'ParameterValue': self.config['database_url']
                    }
                ],
                Capabilities=['CAPABILITY_NAMED_IAM'],
                Tags=[
                    {
                        'Key': 'Project',
                        'Value': 'AWS-Live-Compliance'
                    },
                    {
                        'Key': 'Phase',
                        'Value': '2'
                    }
                ]
            )
            
            logger.info(f"Stack creation initiated: {response['StackId']}")
            
            # Wait for completion
            waiter = self.cloudformation.get_waiter('stack_create_complete')
            waiter.wait(StackName=stack_name)
            
            # Get outputs
            stack_response = self.cloudformation.describe_stacks(StackName=stack_name)
            outputs = {output['OutputKey']: output['OutputValue'] 
                      for output in stack_response['Stacks'][0]['Outputs']}
            
            logger.info("Infrastructure deployed successfully")
            return outputs
            
        except Exception as e:
            logger.error(f"Failed to deploy infrastructure: {e}")
            raise
    
    def setup_cloudtrail_lake(self) -> Dict[str, str]:
        """Setup CloudTrail Lake queries"""
        try:
            from cloudtrail_lake.queries import CloudTrailLakeQueries
            
            queries = CloudTrailLakeQueries(self.session)
            query_ids = queries.create_saved_queries()
            
            logger.info(f"Created CloudTrail Lake queries: {query_ids}")
            return query_ids
            
        except Exception as e:
            logger.error(f"Failed to setup CloudTrail Lake: {e}")
            raise
    
    def setup_scheduled_queries(self) -> Dict[str, str]:
        """Setup scheduled CloudTrail Lake queries"""
        try:
            from cloudtrail_lake.queries import CloudTrailLakeQueries
            
            queries = CloudTrailLakeQueries(self.session)
            rule_arns = queries.create_scheduled_queries()
            
            logger.info(f"Created scheduled queries: {rule_arns}")
            return rule_arns
            
        except Exception as e:
            logger.error(f"Failed to setup scheduled queries: {e}")
            raise
    
    def test_event_processing(self) -> bool:
        """Test event processing pipeline"""
        try:
            # Get queue URL
            response = self.sqs.get_queue_url(QueueName='aws-live-events')
            queue_url = response['QueueUrl']
            
            # Send test message
            test_message = {
                'source': 'aws.config',
                'detail-type': 'Configuration Item Change Notification',
                'detail': {
                    'configurationItem': {
                        'resourceType': 'AWS::IAM::User',
                        'resourceId': 'test-user',
                        'awsRegion': 'us-east-1',
                        'awsAccountId': self.session.client('sts').get_caller_identity()['Account']
                    }
                },
                'id': f"test-{int(time.time())}",
                'time': datetime.utcnow().isoformat() + 'Z'
            }
            
            self.sqs.send_message(
                QueueUrl=queue_url,
                MessageBody=json.dumps(test_message)
            )
            
            logger.info("Test message sent to queue")
            
            # Wait and check if message was processed
            time.sleep(10)
            
            # Check queue depth
            response = self.sqs.get_queue_attributes(
                QueueUrl=queue_url,
                AttributeNames=['ApproximateNumberOfVisibleMessages']
            )
            
            queue_depth = int(response['Attributes']['ApproximateNumberOfVisibleMessages'])
            
            if queue_depth == 0:
                logger.info("Test message processed successfully")
                return True
            else:
                logger.warning(f"Test message not processed, queue depth: {queue_depth}")
                return False
                
        except Exception as e:
            logger.error(f"Failed to test event processing: {e}")
            return False
    
    def setup_monitoring(self) -> Dict[str, str]:
        """Setup CloudWatch monitoring and alarms"""
        try:
            cloudwatch = self.session.client('cloudwatch')
            
            # Get queue URL
            response = self.sqs.get_queue_url(QueueName='aws-live-events')
            queue_url = response['QueueUrl']
            
            # Create queue depth alarm
            cloudwatch.put_metric_alarm(
                AlarmName='aws-live-queue-depth',
                AlarmDescription='SQS queue depth is too high',
                MetricName='ApproximateNumberOfVisibleMessages',
                Namespace='AWS/SQS',
                Statistic='Average',
                Period=300,
                EvaluationPeriods=2,
                Threshold=100,
                ComparisonOperator='GreaterThanThreshold',
                Dimensions=[
                    {
                        'Name': 'QueueName',
                        'Value': 'aws-live-events'
                    }
                ],
                AlarmActions=[
                    f"arn:aws:sns:{self.config.get('region', 'us-east-1')}:{self.session.client('sts').get_caller_identity()['Account']}:aws-live-notifications"
                ]
            )
            
            # Create DLQ depth alarm
            cloudwatch.put_metric_alarm(
                AlarmName='aws-live-dlq-depth',
                AlarmDescription='Dead letter queue has messages',
                MetricName='ApproximateNumberOfVisibleMessages',
                Namespace='AWS/SQS',
                Statistic='Average',
                Period=300,
                EvaluationPeriods=1,
                Threshold=1,
                ComparisonOperator='GreaterThanThreshold',
                Dimensions=[
                    {
                        'Name': 'QueueName',
                        'Value': 'aws-live-events-dlq'
                    }
                ],
                AlarmActions=[
                    f"arn:aws:sns:{self.config.get('region', 'us-east-1')}:{self.session.client('sts').get_caller_identity()['Account']}:aws-live-notifications"
                ]
            )
            
            logger.info("Monitoring alarms created")
            return {
                'queue_depth_alarm': 'aws-live-queue-depth',
                'dlq_depth_alarm': 'aws-live-dlq-depth'
            }
            
        except Exception as e:
            logger.error(f"Failed to setup monitoring: {e}")
            raise
    
    def run_baseline_test(self) -> bool:
        """Run baseline test to verify system functionality"""
        try:
            # Run baseline
            from cli import ComplianceRunner
            runner = ComplianceRunner(self.config)
            results = runner.run_baseline()
            
            # Check results
            findings_count = results['baseline_run']['findings_count']
            success_rate = results['baseline_run']['dashboard']['summary']['by_status']
            
            logger.info(f"Baseline completed: {findings_count} findings")
            logger.info(f"Success rate: {success_rate}")
            
            return findings_count > 0
            
        except Exception as e:
            logger.error(f"Baseline test failed: {e}")
            return False
    
    def deploy_all(self) -> Dict[str, Any]:
        """Deploy complete Phase 2 system"""
        results = {}
        
        try:
            # 1. Deploy infrastructure
            logger.info("Deploying infrastructure...")
            results['infrastructure'] = self.deploy_infrastructure()
            
            # 2. Setup CloudTrail Lake
            logger.info("Setting up CloudTrail Lake...")
            results['cloudtrail_lake'] = self.setup_cloudtrail_lake()
            
            # 3. Setup scheduled queries
            logger.info("Setting up scheduled queries...")
            results['scheduled_queries'] = self.setup_scheduled_queries()
            
            # 4. Setup monitoring
            logger.info("Setting up monitoring...")
            results['monitoring'] = self.setup_monitoring()
            
            # 5. Test event processing
            logger.info("Testing event processing...")
            results['event_processing_test'] = self.test_event_processing()
            
            # 6. Run baseline test
            logger.info("Running baseline test...")
            results['baseline_test'] = self.run_baseline_test()
            
            logger.info("Phase 2 deployment completed successfully!")
            return results
            
        except Exception as e:
            logger.error(f"Deployment failed: {e}")
            raise

def main():
    parser = argparse.ArgumentParser(description='Deploy AWS Live Compliance Phase 2')
    parser.add_argument('--config', required=True, help='Path to configuration file')
    parser.add_argument('--environment', default='dev', help='Environment name')
    parser.add_argument('--dry-run', action='store_true', help='Show what would be deployed')
    
    args = parser.parse_args()
    
    # Load configuration
    with open(args.config, 'r') as f:
        config = yaml.safe_load(f)
    
    config['environment'] = args.environment
    
    # Configure logging
    logging.basicConfig(
        level=logging.INFO,
        format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
    )
    
    if args.dry_run:
        print("Dry run mode - would deploy:")
        print(f"  Environment: {args.environment}")
        print(f"  Region: {config.get('region', 'us-east-1')}")
        print(f"  Evidence Bucket: {config['evidence_bucket']}")
        print(f"  Database URL: {config['database_url'][:20]}...")
        return
    
    try:
        deployer = Phase2Deployer(config)
        results = deployer.deploy_all()
        
        print("\n" + "="*60)
        print("DEPLOYMENT SUMMARY")
        print("="*60)
        print(f"Environment: {args.environment}")
        print(f"Infrastructure: {'✅' if results.get('infrastructure') else '❌'}")
        print(f"CloudTrail Lake: {'✅' if results.get('cloudtrail_lake') else '❌'}")
        print(f"Scheduled Queries: {'✅' if results.get('scheduled_queries') else '❌'}")
        print(f"Monitoring: {'✅' if results.get('monitoring') else '❌'}")
        print(f"Event Processing: {'✅' if results.get('event_processing_test') else '❌'}")
        print(f"Baseline Test: {'✅' if results.get('baseline_test') else '❌'}")
        print("\nNext steps:")
        print("1. Start SQS consumer: python events/sqs_consumer.py --config config.yaml")
        print("2. View dashboard: python ui/coverage_dashboard.py --database-url $DATABASE_URL")
        print("3. Monitor health: python ui/health_dashboard.py --database-url $DATABASE_URL")
        
    except Exception as e:
        logger.error(f"Deployment failed: {e}")
        return 1

if __name__ == '__main__':
    exit(main())

