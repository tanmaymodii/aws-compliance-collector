"""
Service Signal Collector
"""
import boto3
import json
import logging
from datetime import datetime, timezone
from typing import Dict, Any, List, Optional

logger = logging.getLogger(__name__)

class ServiceSignalCollector:
    def __init__(self, session: boto3.Session, sqs_url: str):
        self.session = session
        self.sqs = session.client('sqs')
        self.sqs_url = sqs_url
        self.region = session.region_name
        self.account_id = session.client('sts').get_caller_identity()['Account']

    def _publish_signal(self, signal: Dict[str, Any]):
        """Publish a signal to SQS"""
        try:
            self.sqs.send_message(
                QueueUrl=self.sqs_url,
                MessageBody=json.dumps(signal, default=str)
            )
            logger.debug(f"Published signal: {signal.get('control_id', 'unknown')}")
        except Exception as e:
            logger.error(f"Failed to publish signal: {e}")

    def collect_kms_policy_signals(self):
        """Collect KMS policy signals for SC-12"""
        try:
            kms = self.session.client('kms')
            
            # List all KMS keys
            paginator = kms.get_paginator('list_keys')
            for page in paginator.paginate():
                for key in page['Keys']:
                    try:
                        # Get key policy
                        policy_response = kms.get_key_policy(
                            KeyId=key['KeyId'],
                            PolicyName='default'
                        )
                        
                        signal = {
                            'control_id': 'SC-12-KMS-Policy',
                            'event_type': 'kms_policy_check',
                            'timestamp': datetime.now(timezone.utc).isoformat(),
                            'resource_arn': key['KeyArn'],
                            'resource_type': 'aws.kms.key',
                            'data': {
                                'key_id': key['KeyId'],
                                'policy': policy_response['Policy']
                            }
                        }
                        self._publish_signal(signal)
                        
                    except Exception as e:
                        logger.warning(f"Failed to get policy for key {key['KeyId']}: {e}")
                        
        except Exception as e:
            logger.error(f"Failed to collect KMS policy signals: {e}")

    def collect_ec2_subnet_signals(self):
        """Collect EC2 subnet signals for SC-7"""
        try:
            ec2 = self.session.client('ec2')
            
            # Get VPCs and their subnets
            vpcs = ec2.describe_vpcs()
            for vpc in vpcs['Vpcs']:
                subnets = ec2.describe_subnets(Filters=[{'Name': 'vpc-id', 'Values': [vpc['VpcId']]}])
                
                for subnet in subnets['Subnets']:
                    # Check if subnet is private (no IGW route)
                    route_tables = ec2.describe_route_tables(
                        Filters=[{'Name': 'association.subnet-id', 'Values': [subnet['SubnetId']]}]
                    )
                    
                    is_private = True
                    for rt in route_tables['RouteTables']:
                        for route in rt['Routes']:
                            if route.get('GatewayId', '').startswith('igw-'):
                                is_private = False
                                break
                    
                    signal = {
                        'control_id': 'SC-7-Private-Subnets',
                        'event_type': 'ec2_subnet_check',
                        'timestamp': datetime.now(timezone.utc).isoformat(),
                        'resource_arn': f"arn:aws:ec2:{self.region}:{self.account_id}:subnet/{subnet['SubnetId']}",
                        'resource_type': 'aws.ec2.subnet',
                        'data': {
                            'subnet_id': subnet['SubnetId'],
                            'vpc_id': vpc['VpcId'],
                            'is_private': is_private,
                            'public_ip_on_launch': subnet.get('MapPublicIpOnLaunch', False)
                        }
                    }
                    self._publish_signal(signal)
                    
        except Exception as e:
            logger.error(f"Failed to collect EC2 subnet signals: {e}")

    def collect_waf_coverage_signals(self):
        """Collect WAF coverage signals for SC-5"""
        try:
            wafv2 = self.session.client('wafv2')
            
            # Get all WebACLs
            response = wafv2.list_web_acls(Scope='REGIONAL')
            
            for web_acl in response['WebACLs']:
                # Get associated resources
                try:
                    associated_resources = wafv2.list_resources_for_web_acl(
                        WebACLArn=web_acl['ARN']
                    )
                    
                    signal = {
                        'control_id': 'SC-5-WAF',
                        'event_type': 'waf_coverage_check',
                        'timestamp': datetime.now(timezone.utc).isoformat(),
                        'resource_arn': web_acl['ARN'],
                        'resource_type': 'aws.waf.web_acl',
                        'data': {
                            'web_acl_name': web_acl['Name'],
                            'associated_resources': associated_resources.get('ResourceArns', [])
                        }
                    }
                    self._publish_signal(signal)
                    
                except Exception as e:
                    logger.warning(f"Failed to get associated resources for WebACL {web_acl['ARN']}: {e}")
                    
        except Exception as e:
            logger.error(f"Failed to collect WAF coverage signals: {e}")

    def collect_route53_dnssec_signals(self):
        """Collect Route53 DNSSEC signals for SC-20"""
        try:
            route53 = self.session.client('route53')
            
            # Get hosted zones
            paginator = route53.get_paginator('list_hosted_zones')
            for page in paginator.paginate():
                for zone in page['HostedZones']:
                    try:
                        # Check DNSSEC status
                        dnssec_response = route53.get_dnssec(Id=zone['Id'])
                        
                        signal = {
                            'control_id': 'SC-20-DNSSEC',
                            'event_type': 'route53_dnssec_check',
                            'timestamp': datetime.now(timezone.utc).isoformat(),
                            'resource_arn': f"arn:aws:route53:::hostedzone/{zone['Id']}",
                            'resource_type': 'aws.route53.hosted_zone',
                            'data': {
                                'zone_id': zone['Id'],
                                'zone_name': zone['Name'],
                                'is_private': zone.get('Config', {}).get('PrivateZone', False),
                                'dnssec_status': dnssec_response.get('Status', {}).get('ServeSignature', 'NOT_ENABLED')
                            }
                        }
                        self._publish_signal(signal)
                        
                    except Exception as e:
                        logger.warning(f"Failed to get DNSSEC status for zone {zone['Id']}: {e}")
                        
        except Exception as e:
            logger.error(f"Failed to collect Route53 DNSSEC signals: {e}")

    def collect_ssm_host_protection_signals(self):
        """Collect SSM host protection signals for SC-7(12)"""
        try:
            ssm = self.session.client('ssm')
            
            # Get compliance summaries
            response = ssm.list_compliance_summaries()
            
            for summary in response.get('ComplianceSummaryItems', []):
                signal = {
                    'control_id': 'SC-7(12)-Host-Protections',
                    'event_type': 'ssm_host_protection_check',
                    'timestamp': datetime.now(timezone.utc).isoformat(),
                    'resource_arn': f"arn:aws:ec2:{self.region}:{self.account_id}:instance/{summary.get('InstanceId', 'unknown')}",
                    'resource_type': 'aws.ec2.instance',
                    'data': {
                        'instance_id': summary.get('InstanceId'),
                        'compliance_status': summary.get('ComplianceType'),
                        'execution_summary': summary.get('ExecutionSummary', {}),
                        'severity_count': summary.get('SeveritySummary', {})
                    }
                }
                self._publish_signal(signal)
                
        except Exception as e:
            logger.error(f"Failed to collect SSM host protection signals: {e}")

    def run_all_collectors(self):
        """Run all service signal collectors"""
        logger.info("Running all service signal collectors...")
        
        self.collect_kms_policy_signals()
        self.collect_ec2_subnet_signals()
        self.collect_waf_coverage_signals()
        self.collect_route53_dnssec_signals()
        self.collect_ssm_host_protection_signals()
        
        logger.info("All service signal collectors completed")

def lambda_handler(event, context):
    """Lambda handler for service signal collection"""
    try:
        # Get configuration from environment
        sqs_url = os.getenv('AWS_LIVE_SQS_URL')
        
        if not sqs_url:
            raise ValueError("AWS_LIVE_SQS_URL environment variable is required")
        
        # Initialize collector
        session = boto3.Session()
        collector = ServiceSignalCollector(session, sqs_url)
        
        # Run collectors
        collector.run_all_collectors()
        
        return {
            'statusCode': 200,
            'body': json.dumps({'message': 'Service signal collection completed successfully'})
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
from datetime import datetime, timezone
from typing import Dict, Any, List, Optional

logger = logging.getLogger(__name__)

class ServiceSignalCollector:
    def __init__(self, session: boto3.Session, sqs_url: str):
        self.session = session
        self.sqs = session.client('sqs')
        self.sqs_url = sqs_url
        self.region = session.region_name
        self.account_id = session.client('sts').get_caller_identity()['Account']

    def _publish_signal(self, signal: Dict[str, Any]):
        """Publish a signal to SQS"""
        try:
            self.sqs.send_message(
                QueueUrl=self.sqs_url,
                MessageBody=json.dumps(signal, default=str)
            )
            logger.debug(f"Published signal: {signal.get('control_id', 'unknown')}")
        except Exception as e:
            logger.error(f"Failed to publish signal: {e}")

    def collect_kms_policy_signals(self):
        """Collect KMS policy signals for SC-12"""
        try:
            kms = self.session.client('kms')
            
            # List all KMS keys
            paginator = kms.get_paginator('list_keys')
            for page in paginator.paginate():
                for key in page['Keys']:
                    try:
                        # Get key policy
                        policy_response = kms.get_key_policy(
                            KeyId=key['KeyId'],
                            PolicyName='default'
                        )
                        
                        signal = {
                            'control_id': 'SC-12-KMS-Policy',
                            'event_type': 'kms_policy_check',
                            'timestamp': datetime.now(timezone.utc).isoformat(),
                            'resource_arn': key['KeyArn'],
                            'resource_type': 'aws.kms.key',
                            'data': {
                                'key_id': key['KeyId'],
                                'policy': policy_response['Policy']
                            }
                        }
                        self._publish_signal(signal)
                        
                    except Exception as e:
                        logger.warning(f"Failed to get policy for key {key['KeyId']}: {e}")
                        
        except Exception as e:
            logger.error(f"Failed to collect KMS policy signals: {e}")

    def collect_ec2_subnet_signals(self):
        """Collect EC2 subnet signals for SC-7"""
        try:
            ec2 = self.session.client('ec2')
            
            # Get VPCs and their subnets
            vpcs = ec2.describe_vpcs()
            for vpc in vpcs['Vpcs']:
                subnets = ec2.describe_subnets(Filters=[{'Name': 'vpc-id', 'Values': [vpc['VpcId']]}])
                
                for subnet in subnets['Subnets']:
                    # Check if subnet is private (no IGW route)
                    route_tables = ec2.describe_route_tables(
                        Filters=[{'Name': 'association.subnet-id', 'Values': [subnet['SubnetId']]}]
                    )
                    
                    is_private = True
                    for rt in route_tables['RouteTables']:
                        for route in rt['Routes']:
                            if route.get('GatewayId', '').startswith('igw-'):
                                is_private = False
                                break
                    
                    signal = {
                        'control_id': 'SC-7-Private-Subnets',
                        'event_type': 'ec2_subnet_check',
                        'timestamp': datetime.now(timezone.utc).isoformat(),
                        'resource_arn': f"arn:aws:ec2:{self.region}:{self.account_id}:subnet/{subnet['SubnetId']}",
                        'resource_type': 'aws.ec2.subnet',
                        'data': {
                            'subnet_id': subnet['SubnetId'],
                            'vpc_id': vpc['VpcId'],
                            'is_private': is_private,
                            'public_ip_on_launch': subnet.get('MapPublicIpOnLaunch', False)
                        }
                    }
                    self._publish_signal(signal)
                    
        except Exception as e:
            logger.error(f"Failed to collect EC2 subnet signals: {e}")

    def collect_waf_coverage_signals(self):
        """Collect WAF coverage signals for SC-5"""
        try:
            wafv2 = self.session.client('wafv2')
            
            # Get all WebACLs
            response = wafv2.list_web_acls(Scope='REGIONAL')
            
            for web_acl in response['WebACLs']:
                # Get associated resources
                try:
                    associated_resources = wafv2.list_resources_for_web_acl(
                        WebACLArn=web_acl['ARN']
                    )
                    
                    signal = {
                        'control_id': 'SC-5-WAF',
                        'event_type': 'waf_coverage_check',
                        'timestamp': datetime.now(timezone.utc).isoformat(),
                        'resource_arn': web_acl['ARN'],
                        'resource_type': 'aws.waf.web_acl',
                        'data': {
                            'web_acl_name': web_acl['Name'],
                            'associated_resources': associated_resources.get('ResourceArns', [])
                        }
                    }
                    self._publish_signal(signal)
                    
                except Exception as e:
                    logger.warning(f"Failed to get associated resources for WebACL {web_acl['ARN']}: {e}")
                    
        except Exception as e:
            logger.error(f"Failed to collect WAF coverage signals: {e}")

    def collect_route53_dnssec_signals(self):
        """Collect Route53 DNSSEC signals for SC-20"""
        try:
            route53 = self.session.client('route53')
            
            # Get hosted zones
            paginator = route53.get_paginator('list_hosted_zones')
            for page in paginator.paginate():
                for zone in page['HostedZones']:
                    try:
                        # Check DNSSEC status
                        dnssec_response = route53.get_dnssec(Id=zone['Id'])
                        
                        signal = {
                            'control_id': 'SC-20-DNSSEC',
                            'event_type': 'route53_dnssec_check',
                            'timestamp': datetime.now(timezone.utc).isoformat(),
                            'resource_arn': f"arn:aws:route53:::hostedzone/{zone['Id']}",
                            'resource_type': 'aws.route53.hosted_zone',
                            'data': {
                                'zone_id': zone['Id'],
                                'zone_name': zone['Name'],
                                'is_private': zone.get('Config', {}).get('PrivateZone', False),
                                'dnssec_status': dnssec_response.get('Status', {}).get('ServeSignature', 'NOT_ENABLED')
                            }
                        }
                        self._publish_signal(signal)
                        
                    except Exception as e:
                        logger.warning(f"Failed to get DNSSEC status for zone {zone['Id']}: {e}")
                        
        except Exception as e:
            logger.error(f"Failed to collect Route53 DNSSEC signals: {e}")

    def collect_ssm_host_protection_signals(self):
        """Collect SSM host protection signals for SC-7(12)"""
        try:
            ssm = self.session.client('ssm')
            
            # Get compliance summaries
            response = ssm.list_compliance_summaries()
            
            for summary in response.get('ComplianceSummaryItems', []):
                signal = {
                    'control_id': 'SC-7(12)-Host-Protections',
                    'event_type': 'ssm_host_protection_check',
                    'timestamp': datetime.now(timezone.utc).isoformat(),
                    'resource_arn': f"arn:aws:ec2:{self.region}:{self.account_id}:instance/{summary.get('InstanceId', 'unknown')}",
                    'resource_type': 'aws.ec2.instance',
                    'data': {
                        'instance_id': summary.get('InstanceId'),
                        'compliance_status': summary.get('ComplianceType'),
                        'execution_summary': summary.get('ExecutionSummary', {}),
                        'severity_count': summary.get('SeveritySummary', {})
                    }
                }
                self._publish_signal(signal)
                
        except Exception as e:
            logger.error(f"Failed to collect SSM host protection signals: {e}")

    def run_all_collectors(self):
        """Run all service signal collectors"""
        logger.info("Running all service signal collectors...")
        
        self.collect_kms_policy_signals()
        self.collect_ec2_subnet_signals()
        self.collect_waf_coverage_signals()
        self.collect_route53_dnssec_signals()
        self.collect_ssm_host_protection_signals()
        
        logger.info("All service signal collectors completed")

def lambda_handler(event, context):
    """Lambda handler for service signal collection"""
    try:
        # Get configuration from environment
        sqs_url = os.getenv('AWS_LIVE_SQS_URL')
        
        if not sqs_url:
            raise ValueError("AWS_LIVE_SQS_URL environment variable is required")
        
        # Initialize collector
        session = boto3.Session()
        collector = ServiceSignalCollector(session, sqs_url)
        
        # Run collectors
        collector.run_all_collectors()
        
        return {
            'statusCode': 200,
            'body': json.dumps({'message': 'Service signal collection completed successfully'})
        }
        
    except Exception as e:
        logger.error(f"Lambda handler failed: {e}")
        return {
            'statusCode': 500,
            'body': json.dumps({'error': str(e)})
        }







