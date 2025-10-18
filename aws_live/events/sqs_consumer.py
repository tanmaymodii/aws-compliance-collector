"""
SQS Consumer - Handles events from EventBridge and triggers selective re-evaluations
"""
import json
import boto3
import logging
from datetime import datetime
from typing import Dict, Any, Optional, List
import time
import os
import sys

# Add the parent directory to the path
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

# Environment variables
SQS_URL = os.getenv('AWS_LIVE_SQS_URL')
AWS_REGION = os.getenv('AWS_LIVE_REGION', 'us-east-1')
DB_URL = os.getenv('DB_URL')
EVIDENCE_BUCKET = os.getenv('EVIDENCE_BUCKET')
LAKE_WORKGROUP = os.getenv('LAKE_WORKGROUP', 'CloudTrailLakeDefault')

from evaluator.dispatcher import evaluate_control
from registry.load import controls_for_resource
from storage.state import StateStorage
from storage.evidence import EvidenceStorage

logger = logging.getLogger(__name__)

class SQSConsumer:
    def __init__(self, config: Dict[str, Any]):
        self.config = config
        self.session = boto3.Session(
            region_name=config.get('region', 'us-east-1'),
            profile_name=config.get('profile')
        )
        
        self.sqs = self.session.client('sqs')
        self.queue_url = config['sqs_queue_url']
        self.dlq_url = config.get('dlq_url')
        
        # Initialize storage
        self.state_storage = StateStorage(config['database_url'])
        self.evidence_storage = EvidenceStorage(
            self.session,
            config['evidence_bucket'],
            config.get('evidence_prefix', 'evidence')
        )
        
        # Initialize collectors
        self.collectors = self._init_collectors()
        
        # Load registry
        self.registry = self._load_registry()
    
    def _init_collectors(self) -> Dict[str, Any]:
        """Initialize collectors for different resource types"""
        from collectors.iam import IAMCollector
        from collectors.s3 import S3Collector
        from collectors.ec2 import EC2Collector
        from collectors.rds import RDSCollector
        from collectors.kms import KMSCollector
        from collectors.cloudtrail import CloudTrailCollector
        from collectors.securityhub import SecurityHubCollector
        from collectors.guardduty import GuardDutyCollector
        
        return {
            'iam': IAMCollector(self.session),
            's3': S3Collector(self.session),
            'ec2': EC2Collector(self.session),
            'rds': RDSCollector(self.session),
            'kms': KMSCollector(self.session),
            'cloudtrail': CloudTrailCollector(self.session),
            'securityhub': SecurityHubCollector(self.session),
            'guardduty': GuardDutyCollector(self.session)
        }
    
    def _load_registry(self) -> Dict[str, Any]:
        """Load the control registry"""
        import yaml
        with open(self.config['registry_path'], 'r') as f:
            return yaml.safe_load(f)
    
    def parse_event(self, event: Dict[str, Any]) -> tuple:
        """
        Parse event to extract resource type and ARN
        
        Args:
            event: EventBridge event
            
        Returns:
            Tuple of (resource_type, arn, region, account_id)
        """
        try:
            # Handle AWS Config events
            if event.get('source') == 'aws.config':
                detail = event.get('detail', {})
                configuration_item = detail.get('configurationItem', {})
                
                resource_type = configuration_item.get('resourceType', '').lower().replace('::', '.')
                resource_id = configuration_item.get('resourceId', '')
                region = configuration_item.get('awsRegion', '')
                account_id = configuration_item.get('awsAccountId', '')
                
                # Construct ARN
                if resource_type == 'aws.s3.bucket':
                    arn = f"arn:aws:s3:::{resource_id}"
                elif resource_type == 'aws.iam.user':
                    arn = f"arn:aws:iam::{account_id}:user/{resource_id}"
                elif resource_type == 'aws.iam.policy':
                    arn = f"arn:aws:iam::{account_id}:policy/{resource_id}"
                elif resource_type == 'aws.ec2.instance':
                    arn = f"arn:aws:ec2:{region}:{account_id}:instance/{resource_id}"
                elif resource_type == 'aws.ec2.volume':
                    arn = f"arn:aws:ec2:{region}:{account_id}:volume/{resource_id}"
                elif resource_type == 'aws.rds.instance':
                    arn = f"arn:aws:rds:{region}:{account_id}:db:{resource_id}"
                elif resource_type == 'aws.kms.key':
                    arn = f"arn:aws:kms:{region}:{account_id}:key/{resource_id}"
                else:
                    arn = f"arn:aws:{resource_type.replace('.', ':')}:{region}:{account_id}:{resource_id}"
                
                return resource_type, arn, region, account_id
            
            # Handle Security Hub events
            elif event.get('source') == 'aws.securityhub':
                detail = event.get('detail', {})
                findings = detail.get('findings', [])
                
                if findings:
                    finding = findings[0]
                    product_arn = finding.get('ProductArn', '')
                    resource_arn = finding.get('Resources', [{}])[0].get('Id', '')
                    
                    # Extract resource type from product ARN
                    if 'securityhub' in product_arn:
                        resource_type = 'aws.securityhub.hub'
                    else:
                        resource_type = 'unknown'
                    
                    return resource_type, resource_arn, 'us-east-1', 'unknown'
            
            # Handle CloudTrail events
            elif event.get('source') == 'aws.cloudtrail':
                detail = event.get('detail', {})
                event_name = detail.get('eventName', '')
                
                if 'CreateTrail' in event_name or 'UpdateTrail' in event_name:
                    resource_type = 'aws.cloudtrail.trail'
                    trail_name = detail.get('requestParameters', {}).get('name', '')
                    region = detail.get('awsRegion', '')
                    account_id = detail.get('userIdentity', {}).get('accountId', '')
                    arn = f"arn:aws:cloudtrail:{region}:{account_id}:trail/{trail_name}"
                    
                    return resource_type, arn, region, account_id
            
            return None, None, None, None
            
        except Exception as e:
            logger.error(f"Failed to parse event: {e}")
            return None, None, None, None
    
    def fetch_current_state(self, resource_type: str, arn: str, region: str, account_id: str) -> Dict[str, Any]:
        """
        Fetch current state of a resource using appropriate collector
        
        Args:
            resource_type: Type of resource
            arn: Resource ARN
            region: AWS region
            account_id: AWS account ID
            
        Returns:
            Resource data
        """
        try:
            # Map resource types to collectors
            type_mapping = {
                'aws.iam.user': ('iam', 'users'),
                'aws.iam.account': ('iam', 'account_summary'),
                'aws.iam.policy': ('iam', 'policies'),
                'aws.s3.bucket': ('s3', 'buckets'),
                'aws.ec2.instance': ('ec2', 'instances'),
                'aws.ec2.volume': ('ec2', 'volumes'),
                'aws.ec2.security_group': ('ec2', 'security_groups'),
                'aws.ec2.vpc': ('ec2', 'vpcs'),
                'aws.ec2.snapshot': ('ec2', 'snapshots'),
                'aws.rds.instance': ('rds', 'instances'),
                'aws.rds.snapshot': ('rds', 'snapshots'),
                'aws.kms.key': ('kms', 'keys'),
                'aws.cloudtrail.trail': ('cloudtrail', 'trails'),
                'aws.securityhub.hub': ('securityhub', 'hubs'),
                'aws.guardduty.detector': ('guardduty', 'detectors'),
                'aws.config.recorder': ('config', 'recorders')
            }
            
            if resource_type in type_mapping:
                collector_name, data_path = type_mapping[resource_type]
                collector = self.collectors[collector_name]
                
                # Collect data
                evidence = collector.collect_all()
                
                # Extract specific resource data
                if data_path in evidence[collector_name]:
                    resources = evidence[collector_name][data_path]
                    if isinstance(resources, list):
                        # Find the specific resource by ARN
                        for resource in resources:
                            if resource.get('Arn') == arn or resource.get('arn') == arn:
                                return resource
                    else:
                        return resources
                
                # If not found, return basic info
                return {
                    'Arn': arn,
                    'ResourceType': resource_type,
                    'Region': region,
                    'AccountId': account_id,
                    'LastModified': datetime.utcnow().isoformat()
                }
            
            return {
                'Arn': arn,
                'ResourceType': resource_type,
                'Region': region,
                'AccountId': account_id,
                'LastModified': datetime.utcnow().isoformat()
            }
            
        except Exception as e:
            logger.error(f"Failed to fetch current state for {resource_type} {arn}: {e}")
            return {
                'Arn': arn,
                'ResourceType': resource_type,
                'Region': region,
                'AccountId': account_id,
                'Error': str(e),
                'LastModified': datetime.utcnow().isoformat()
            }
    
    def handle_event(self, event: Dict[str, Any]) -> bool:
        """
        Handle a single event
        
        Args:
            event: EventBridge event
            
        Returns:
            True if successful
        """
        try:
            logger.info(f"Processing event: {event.get('id', 'unknown')}")
            
            # Parse event
            resource_type, arn, region, account_id = self.parse_event(event)
            
            if not resource_type or not arn:
                logger.warning(f"Could not parse event: {event}")
                return False
            
            logger.info(f"Parsed event: {resource_type} {arn}")
            
            # Fetch current state
            resource_data = self.fetch_current_state(resource_type, arn, region, account_id)
            
            # Store resource
            self.state_storage.upsert_resource(
                arn, resource_type, region, account_id,
                resource_data, resource_data.get('Tags', {})
            )
            
            # Find impacted controls
            controls = controls_for_resource(resource_type, self.registry)
            
            logger.info(f"Found {len(controls)} controls for {resource_type}")
            
            # Evaluate each control
            for control in controls:
                try:
                    result = evaluate_control(control, resource_data, self.session)
                    
                    # Store finding
                    self.state_storage.upsert_finding(
                        control['id'], arn, resource_type,
                        result['status'], result.get('evidence', {}),
                        result.get('error_message')
                    )
                    
                    # Store evidence if needed
                    if result.get('evidence_refs'):
                        for ref in result['evidence_refs']:
                            self.evidence_storage.write_evidence(
                                control['id'], resource_type, ref
                            )
                    
                    # Notify UI (placeholder)
                    self.notify_ui(control['id'], arn, result['status'])
                    
                except Exception as e:
                    logger.error(f"Failed to evaluate control {control['id']}: {e}")
                    self.state_storage.upsert_finding(
                        control['id'], arn, resource_type,
                        'UNKNOWN', {}, str(e)
                    )
            
            return True
            
        except Exception as e:
            logger.error(f"Failed to handle event: {e}")
            return False
    
    def notify_ui(self, control_id: str, arn: str, status: str):
        """Notify UI of finding update (placeholder)"""
        logger.info(f"UI notification: {control_id} {arn} -> {status}")
        # TODO: Implement UI notification (SNS, WebSocket, etc.)
    
    def poll_sqs(self) -> List[Dict[str, Any]]:
        """
        Poll SQS for messages
        
        Returns:
            List of messages
        """
        try:
            response = self.sqs.receive_message(
                QueueUrl=self.queue_url,
                MaxNumberOfMessages=10,
                WaitTimeSeconds=20,
                MessageAttributeNames=['All']
            )
            
            return response.get('Messages', [])
            
        except Exception as e:
            logger.error(f"Failed to poll SQS: {e}")
            return []
    
    def delete_message(self, receipt_handle: str):
        """Delete message from SQS"""
        try:
            self.sqs.delete_message(
                QueueUrl=self.queue_url,
                ReceiptHandle=receipt_handle
            )
        except Exception as e:
            logger.error(f"Failed to delete message: {e}")
    
    def send_to_dlq(self, message: Dict[str, Any], error: Exception):
        """Send message to dead letter queue"""
        if not self.dlq_url:
            logger.error(f"No DLQ configured, dropping message: {error}")
            return
        
        try:
            self.sqs.send_message(
                QueueUrl=self.dlq_url,
                MessageBody=json.dumps({
                    'original_message': message,
                    'error': str(error),
                    'timestamp': datetime.utcnow().isoformat()
                })
            )
        except Exception as e:
            logger.error(f"Failed to send to DLQ: {e}")
    
    def run_loop(self):
        """Main event processing loop"""
        logger.info("Starting SQS consumer loop...")
        
        while True:
            try:
                messages = self.poll_sqs()
                
                for message in messages:
                    try:
                        # Parse message body
                        event = json.loads(message['Body'])
                        
                        # Handle event
                        success = self.handle_event(event)
                        
                        if success:
                            self.delete_message(message['ReceiptHandle'])
                        else:
                            # Send to DLQ after max retries
                            retry_count = int(message.get('Attributes', {}).get('ApproximateReceiveCount', 1))
                            if retry_count >= 3:
                                self.send_to_dlq(message, Exception("Max retries exceeded"))
                                self.delete_message(message['ReceiptHandle'])
                            else:
                                # Let message retry
                                pass
                        
                    except Exception as e:
                        logger.error(f"Failed to process message: {e}")
                        self.send_to_dlq(message, e)
                        self.delete_message(message['ReceiptHandle'])
                
                # Small delay to prevent excessive polling
                time.sleep(1)
                
            except KeyboardInterrupt:
                logger.info("Shutting down SQS consumer...")
                break
            except Exception as e:
                logger.error(f"Error in main loop: {e}")
                time.sleep(5)  # Back off on error

def main():
    """Main entry point"""
    import argparse
    import yaml
    
    parser = argparse.ArgumentParser(description='AWS Live Compliance SQS Consumer')
    parser.add_argument('--config', required=True, help='Path to configuration file')
    
    args = parser.parse_args()
    
    # Load configuration
    with open(args.config, 'r') as f:
        config = yaml.safe_load(f)
    
    # Configure logging
    logging.basicConfig(
        level=logging.INFO,
        format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
    )
    
    # Start consumer
    consumer = SQSConsumer(config)
    consumer.run_loop()

if __name__ == '__main__':
    main()
