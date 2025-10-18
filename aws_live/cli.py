"""
AWS Live Compliance CLI - Main entry point for baseline runs
"""
import argparse
import boto3
import yaml
import json
import logging
from datetime import datetime
from typing import Dict, Any, List
import os
import sys

# Add the aws_live directory to the path
sys.path.append(os.path.dirname(os.path.abspath(__file__)))

from collectors.iam import IAMCollector
from collectors.s3 import S3Collector
from collectors.ec2 import EC2Collector
from collectors.rds import RDSCollector
from collectors.kms import KMSCollector
from collectors.cloudtrail import CloudTrailCollector
from collectors.securityhub import SecurityHubCollector
from collectors.guardduty import GuardDutyCollector
from collectors.cloudwatch_logs import CloudWatchLogsCollector
from collectors.route53 import Route53Collector
from collectors.waf import WAFCollector
from collectors.ssm import SSMCollector
from collectors.config_rules import ConfigRulesCollector
from collectors.inspector import InspectorCollector
from collectors.acm import ACMCollector
from collectors.cloudfront import CloudFrontCollector
from collectors.elbv2 import ELBv2Collector
from collectors.apigateway import APIGatewayCollector
from collectors.redshift import RedshiftCollector
from collectors.cognito import CognitoCollector
from collectors.directconnect import DirectConnectCollector
from collectors.vpc import VPCCollector
from collectors.backup import BackupCollector
from collectors.ecs import ECSCollector
from collectors.lambda_collector import LambdaCollector
from collectors.mock_data import MockDataCollector
from collectors.cloudwatch import CloudWatchCollector
from collectors.sns import SNSCollector
from collectors.dynamodb import DynamoDBCollector
from evaluator.rules import RulesEngine
from storage.evidence import EvidenceStorage
from storage.state import StateStorage

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

class ComplianceRunner:
    def __init__(self, config: Dict[str, Any]):
        self.config = config
        self.session = boto3.Session(
            region_name=config.get('region', 'us-east-1'),
            profile_name=config.get('profile')
        )
        
        # Initialize collectors
        self.collectors = {
            'iam': IAMCollector(self.session),
            's3': S3Collector(self.session),
            'ec2': EC2Collector(self.session),
            'rds': RDSCollector(self.session),
            'kms': KMSCollector(self.session),
            'cloudtrail': CloudTrailCollector(self.session),
            'securityhub': SecurityHubCollector(self.session),
            'guardduty': GuardDutyCollector(self.session),
            'logs': CloudWatchLogsCollector(self.session),
            'route53': Route53Collector(self.session),
            'waf': WAFCollector(self.session),
            'ssm': SSMCollector(self.session),
            'config_rules': ConfigRulesCollector(self.session),
            'inspector': InspectorCollector(self.session),
            'acm': ACMCollector(self.session),
            'cloudfront': CloudFrontCollector(self.session),
            'elbv2': ELBv2Collector(self.session),
            'apigateway': APIGatewayCollector(self.session),
            'redshift': RedshiftCollector(self.session),
            'cognito': CognitoCollector(self.session),
            'directconnect': DirectConnectCollector(self.session),
            'vpc': VPCCollector(self.session),
            'backup': BackupCollector(self.session),
            'ecs': ECSCollector(self.session),
            'lambda': LambdaCollector(self.session),
            'mock_data': MockDataCollector(self.session),
            'cloudwatch': CloudWatchCollector(self.session),
            'sns': SNSCollector(self.session),
            'dynamodb': DynamoDBCollector(self.session)
        }
        
        # Initialize evaluator and storage
        self.rules_engine = RulesEngine()
        self.evidence_storage = EvidenceStorage(
            self.session,
            config['evidence_bucket'],
            config.get('evidence_prefix', 'evidence')
        )
        self.state_storage = StateStorage(config['database_url'])
        
        # Load registry
        self.registry = self._load_registry()
    
    def _load_registry(self) -> Dict[str, Any]:
        """Load the control registry"""
        try:
            with open(self.config['registry_path'], 'r') as f:
                registry = yaml.safe_load(f)
            logger.info(f"Loaded {len(registry.get('controls', []))} controls from registry")
            return registry
        except Exception as e:
            logger.error(f"Failed to load registry: {e}")
            raise
    
    def collect_evidence(self) -> Dict[str, Any]:
        """Collect evidence from all sources with atomic storage"""
        evidence = {}
        evidence_refs = {}
        successful_collections = 0
        total_collections = len(self.collectors)
        
        # Get account ID and region for evidence storage
        try:
            sts_client = self.session.client('sts')
            account_id = sts_client.get_caller_identity()['Account']
            region = self.session.region_name
        except Exception as e:
            logger.warning(f"Failed to get account info: {e}")
            account_id = "unknown"
            region = "unknown"
        
        for name, collector in self.collectors.items():
            try:
                logger.info(f"Collecting evidence from {name}...")
                collector_evidence = collector.collect_all()
                
                # Store evidence atomically for each resource
                for resource_type, resources in collector_evidence.items():
                    if isinstance(resources, list):
                        for resource in resources:
                            resource_arn = resource.get('Arn') or resource.get('arn') or f"arn:aws:{resource_type.replace('.', ':')}:{region}:{account_id}:{resource.get('id', 'unknown')}"
                            
                            # Store evidence atomically
                            evidence_result = self.evidence_storage.put_evidence_and_link(
                                control_id="baseline",
                                resource_type=resource_type,
                                evidence={resource_type: resource},
                                account_id=account_id,
                                region=region,
                                api_name=name,
                                request_id=f"baseline-{datetime.utcnow().strftime('%Y%m%d%H%M%S')}",
                                resource_arn=resource_arn
                            )
                            
                            if evidence_result.get('verified'):
                                evidence_refs[resource_arn] = evidence_result['evidence_key']
                                logger.debug(f"Stored evidence for {resource_arn}: {evidence_result['evidence_key']}")
                            else:
                                logger.error(f"Failed to store evidence for {resource_arn}: {evidence_result.get('error')}")
                    else:
                        # Handle non-list evidence (e.g., account-level data)
                        evidence_result = self.evidence_storage.put_evidence_and_link(
                            control_id="baseline",
                            resource_type=resource_type,
                            evidence={resource_type: resources},
                            account_id=account_id,
                            region=region,
                            api_name=name,
                            request_id=f"baseline-{datetime.utcnow().strftime('%Y%m%d%H%M%S')}"
                        )
                        
                        if evidence_result.get('verified'):
                            evidence_refs[f"{name}:{resource_type}"] = evidence_result['evidence_key']
                            logger.debug(f"Stored evidence for {name}:{resource_type}: {evidence_result['evidence_key']}")
                        else:
                            logger.error(f"Failed to store evidence for {name}:{resource_type}: {evidence_result.get('error')}")
                
                evidence.update(collector_evidence)
                successful_collections += 1
                logger.info(f"Successfully collected and stored evidence from {name}")
                
            except Exception as e:
                logger.error(f"Failed to collect evidence from {name}: {e}")
                evidence[name] = {"error": str(e), "timestamp": datetime.utcnow().isoformat()}
        
        # Store evidence references for later linking
        self.evidence_refs = evidence_refs
        
        success_rate = (successful_collections / total_collections) * 100
        logger.info(f"Evidence collection completed: {successful_collections}/{total_collections} successful ({success_rate:.1f}%)")
        
        return evidence
    
    def evaluate_controls(self, evidence: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Evaluate all controls against collected evidence"""
        findings = []
        controls = self.registry.get('controls', [])
        
        for control in controls:
            control_id = control['id']
            resource_types = control.get('resource_types', [])
            pass_if = control.get('pass_if', 'true')
            live_sources = control.get('live_sources', [])
            
            logger.info(f"Evaluating control {control_id}...")
            
            # Filter evidence for this control's sources
            control_evidence = {}
            for source in live_sources:
                if source in evidence:
                    control_evidence[source] = evidence[source]
            
            # Evaluate for each resource type
            for resource_type in resource_types:
                try:
                    # Find resources of this type in evidence
                    resources = self._find_resources_by_type(evidence, resource_type)
                    
                    if not resources:
                        logger.warning(f"No resources found for {resource_type} in control {control_id}")
                        continue
                    
                    for resource in resources:
                        resource_arn = resource.get('Arn') or resource.get('arn') or f"arn:aws:{resource_type.replace('.', ':')}:{self.session.region_name}:{self.session.client('sts').get_caller_identity()['Account']}:{resource.get('id', 'unknown')}"
                        
                        # Evaluate the control
                        status, error_message = self._evaluate_control(
                            control_id, resource_type, resource_arn, 
                            pass_if, control_evidence, resource
                        )
                        
                        # Get evidence reference for this resource
                        evidence_ref = self.evidence_refs.get(resource_arn, None)
                        
                        finding = {
                            'control_id': control_id,
                            'resource_arn': resource_arn,
                            'resource_type': resource_type,
                            'status': status,
                            'evidence': control_evidence,
                            'evidence_ref': evidence_ref,
                            'error_message': error_message,
                            'evaluated_at': datetime.utcnow().isoformat()
                        }
                        
                        findings.append(finding)
                        
                        # Store in database with evidence reference
                        self.state_storage.upsert_finding(
                            control_id, resource_arn, resource_type,
                            status, control_evidence, error_message, evidence_ref
                        )
                        
                        # Store resource
                        self.state_storage.upsert_resource(
                            resource_arn, resource_type, self.session.region_name,
                            self.session.client('sts').get_caller_identity()['Account'],
                            resource, resource.get('Tags', {})
                        )
                
                except Exception as e:
                    logger.error(f"Failed to evaluate control {control_id} for {resource_type}: {e}")
                    finding = {
                        'control_id': control_id,
                        'resource_arn': f"unknown:{resource_type}",
                        'resource_type': resource_type,
                        'status': 'UNKNOWN',
                        'evidence': control_evidence,
                        'error_message': str(e),
                        'evaluated_at': datetime.utcnow().isoformat()
                    }
                    findings.append(finding)
        
        return findings
    
    def _find_resources_by_type(self, evidence: Dict[str, Any], resource_type: str) -> List[Dict[str, Any]]:
        """Find resources of a specific type in evidence"""
        resources = []
        
        # Map resource types to evidence paths
        type_mapping = {
            # IAM resources
            'aws.iam.user': ('iam', 'users'),
            'aws.iam.account': ('iam', 'account_summary'),
            'aws.iam.policy': ('iam', 'policies'),
            'aws.iam.role': ('iam', 'roles'),
            'aws.iam.server_certificate': ('iam', 'server_certificates'),
            
            # S3 resources
            'aws.s3.bucket': ('s3', 'buckets'),
            
            # EC2 resources
            'aws.ec2.instance': ('ec2', 'instances'),
            'aws.ec2.volume': ('ec2', 'volumes'),
            'aws.ec2.security_group': ('ec2', 'security_groups'),
            'aws.ec2.vpc': ('ec2', 'vpcs'),
            'aws.ec2.snapshot': ('ec2', 'snapshots'),
            'aws.ec2.image': ('ec2', 'images'),
            'aws.ec2.vpc_peering': ('vpc', 'peering_connections'),
            
            # RDS resources
            'aws.rds.instance': ('rds', 'instances'),
            'aws.rds.snapshot': ('rds', 'snapshots'),
            
            # KMS resources
            'aws.kms.key': ('kms', 'keys'),
            
            # CloudTrail resources
            'aws.cloudtrail.trail': ('cloudtrail', 'trails'),
            'aws.cloudtrail.event': ('cloudtrail', 'events'),
            
            # Security Hub resources
            'aws.securityhub.hub': ('securityhub', 'hubs'),
            'aws.securityhub.finding': ('securityhub', 'findings'),
            
            # GuardDuty resources
            'aws.guardduty.detector': ('guardduty', 'detectors'),
            
            # Config resources
            'aws.config.recorder': ('config', 'recorders'),
            'aws.config.rule': ('config_rules', 'rules'),
            
            # CloudWatch Logs resources
            'aws.logs.log_group': ('cloudwatch_logs', 'log_groups'),
            'aws.logs.loggroup': ('cloudwatch_logs', 'log_groups'),
            
            # CloudWatch resources (alarms and metrics)
            'aws.cloudwatch.alarm': ('cloudwatch', 'alarms'),
            'aws.cloudwatch.metric': ('cloudwatch', 'metrics'),
            
            # ACM resources
            'aws.acm.certificate': ('acm', 'certificates'),
            
            # Backup resources
            'aws.backup.backup_vault': ('backup', 'backup_vaults'),
            
            # Route53 resources
            'aws.route53.hosted_zone': ('route53', 'hosted_zones'),
            'aws.route53.hostedzone': ('route53', 'hosted_zones'),
            
            # WAF resources
            'aws.waf.web_acl': ('waf', 'web_acls'),
            'aws.wafv2.web_acl': ('waf', 'web_acls'),
            
            # Load Balancer resources
            'aws.elbv2.load_balancer': ('elbv2', 'load_balancers'),
            
            # API Gateway resources
            'aws.apigateway.restapi': ('apigateway', 'rest_apis'),
            
            # CloudFront resources
            'aws.cloudfront.distribution': ('cloudfront', 'distributions'),
            
            # Inspector resources
            'aws.inspector.assessment': ('inspector', 'assessments'),
            'aws.inspector.finding': ('inspector', 'findings'),
            
            # Redshift resources
            'aws.redshift.cluster': ('redshift', 'clusters'),
            
            # ECS resources
            'aws.ecs.cluster': ('ecs', 'clusters'),
            'aws.ecs.service': ('ecs', 'services'),
            'aws.ecs.task': ('ecs', 'tasks'),
            
            # Lambda resources
            'aws.lambda.function': ('lambda', 'functions'),
            
            # DynamoDB resources
            'aws.dynamodb.table': ('dynamodb', 'tables'),
            
            # SNS resources
            'aws.sns.topic': ('sns', 'topics'),
            
            # EFS resources
            'aws.efs.file_system': ('efs', 'file_systems'),
            
            # Elasticsearch resources
            'aws.elasticsearch.domain': ('elasticsearch', 'domains'),
            
            # DirectConnect resources
            'aws.directconnect.connection': ('directconnect', 'connections'),
            
            # VPC resources
            'aws.vpc.vpc': ('vpc', 'vpcs'),
            'aws.vpc.vpn_connection': ('vpc', 'vpn_connections'),
            
            # SSM resources
            'aws.ssm.maintenance_window': ('ssm', 'maintenance_windows'),
            'aws.ssm.patch_compliance': ('ssm', 'patch_compliance'),
            'aws.ssm.managed_instance': ('ssm', 'instances'),
            'aws.ssm.automation': ('ssm', 'automations'),
            'aws.ssm.document': ('ssm', 'documents'),
            
            # Organizations resources
            'aws.organizations.policy': ('organizations', 'policies'),
            'aws.organizations.account': ('organizations', 'accounts'),
            
            # CodePipeline resources
            'aws.codepipeline.pipeline': ('codepipeline', 'pipelines'),
            
            # CodeBuild resources
            'aws.codebuild.project': ('codebuild', 'projects'),
            
            # FSx resources
            'aws.fsx.file_system': ('fsx', 'file_systems'),
            
            # SageMaker resources
            'aws.sagemaker.notebook_instance': ('sagemaker', 'notebook_instances'),
            
            # Cognito resources (from mock data)
            'aws.cognito.user_pool': ('cognito', 'user_pools'),
            
            # Mock data resources
            'aws.waf.web_acl': ('waf', 'web_acls'),
            'aws.vpc.peering_connection': ('vpc', 'peering_connections'),
            'aws.vpc.vpn_connection': ('vpc', 'vpn_connections'),
            'aws.directconnect.connection': ('directconnect', 'connections'),
            'aws.acm.certificate': ('acm', 'certificates'),
            'aws.cloudfront.distribution': ('cloudfront', 'distributions'),
            'aws.elbv2.load_balancer': ('elbv2', 'load_balancers'),
            'aws.apigateway.restapi': ('apigateway', 'rest_apis'),
            'aws.redshift.cluster': ('redshift', 'clusters'),
            'aws.ecs.cluster': ('ecs', 'clusters'),
            'aws.ecs.service': ('ecs', 'services'),
            'aws.ecs.task': ('ecs', 'tasks'),
            'aws.lambda.function': ('lambda', 'functions'),
            'aws.backup.backup_vault': ('backup', 'backup_vaults'),
            'aws.inspector.assessment': ('inspector', 'assessments'),
            'aws.inspector.finding': ('inspector', 'findings')
        }
        
        if resource_type in type_mapping:
            source, path = type_mapping[resource_type]
            if source is None:
                # Direct key access (e.g., aws.logs.log_group)
                if path in evidence:
                    data = evidence[path]
                    if isinstance(data, list):
                        resources.extend(data)
                    else:
                        resources.append(data)
            else:
                # Nested access (e.g., evidence[source][path])
                if source in evidence and path in evidence[source]:
                    data = evidence[source][path]
                    if isinstance(data, list):
                        resources.extend(data)
                    else:
                        resources.append(data)
        
        return resources
    
    def _evaluate_control(self, control_id: str, resource_type: str, resource_arn: str,
                         pass_if: str, evidence: Dict[str, Any], resource: Dict[str, Any]) -> tuple:
        """Evaluate a single control against evidence"""
        try:
            # Prepare evaluation context
            context = {
                **evidence,
                'resource': resource,
                'control_id': control_id,
                'resource_type': resource_type,
                'resource_arn': resource_arn
            }
            
            # Evaluate the pass_if expression
            result = self.rules_engine.evaluate(pass_if, context)
            
            if isinstance(result, bool):
                status = 'PASS' if result else 'FAIL'
                return status, None
            else:
                return 'UNKNOWN', f"Expression returned non-boolean result: {result}"
                
        except Exception as e:
            return 'UNKNOWN', str(e)
    
    def generate_dashboard_data(self, findings: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Generate dashboard data from findings"""
        summary = self.state_storage.get_findings_summary()
        
        # Add additional metrics
        total_controls = len(self.registry.get('controls', []))
        total_resources = len(set(f['resource_arn'] for f in findings))
        
        return {
            'summary': summary,
            'total_controls': total_controls,
            'total_resources': total_resources,
            'generated_at': datetime.utcnow().isoformat()
        }
    
    def run_baseline(self) -> Dict[str, Any]:
        """Run the complete baseline assessment"""
        logger.info("Starting baseline compliance assessment...")
        
        # Collect evidence
        evidence = self.collect_evidence()
        
        # Store evidence
        evidence_key = f"baseline_{datetime.utcnow().strftime('%Y%m%dT%H%M%SZ')}.json"
        self.evidence_storage.write_evidence('baseline', 'all', evidence)
        
        # Evaluate controls
        findings = self.evaluate_controls(evidence)
        
        # Generate dashboard data
        dashboard = self.generate_dashboard_data(findings)
        
        # Save results
        results = {
            'baseline_run': {
                'timestamp': datetime.utcnow().isoformat(),
                'region': self.session.region_name,
                'account_id': self.session.client('sts').get_caller_identity()['Account'],
                'evidence_key': evidence_key,
                'findings_count': len(findings),
                'dashboard': dashboard
            },
            'findings': findings
        }
        
        # Save to file
        results_file = f"baseline_results_{datetime.utcnow().strftime('%Y%m%dT%H%M%SZ')}.json"
        with open(results_file, 'w') as f:
            json.dump(results, f, indent=2, default=str)
        
        # Upload to S3
        s3_key = f"baseline_results_{datetime.utcnow().strftime('%Y%m%dT%H%M%SZ')}.json"
        self.evidence_storage.s3.put_object(
            Bucket=self.evidence_storage.bucket_name,
            Key=s3_key,
            Body=open(results_file, 'rb'),
            ContentType='application/json',
            ServerSideEncryption='AES256'
        )
        
        # Create control slices and publish SNS notification
        try:
            account_id = self.session.client('sts').get_caller_identity()['Account']
            region = self.session.region_name or 'us-east-1'
            
            # Create control slices
            slice_result = self.evidence_storage.create_control_slices(
                findings=findings,
                run_id=datetime.utcnow().strftime('%Y%m%dT%H%M%SZ'),
                account_id=account_id,
                region=region
            )
            
            if 'error' not in slice_result:
                logger.info(f"✅ Created {slice_result['total_controls']} control slice files")
                logger.info(f"📁 Findings prefix: {slice_result['findings_prefix']}")
            else:
                logger.warning(f"⚠️ Control slice creation failed: {slice_result['error']}")
                
        except Exception as e:
            logger.warning(f"⚠️ Failed to create control slices: {e}")
        
        logger.info(f"Baseline assessment completed. Results saved to {results_file}")
        logger.info(f"Dashboard summary: {dashboard['summary']}")
        
        return results

def main():
    parser = argparse.ArgumentParser(description='AWS Live Compliance Baseline Runner')
    parser.add_argument('--config', required=True, help='Path to configuration file')
    parser.add_argument('--region', help='AWS region to assess')
    parser.add_argument('--profile', help='AWS profile to use')
    parser.add_argument('--evidence-bucket', help='S3 bucket for evidence storage')
    parser.add_argument('--database-url', help='PostgreSQL database URL', default='postgresql://username:password@localhost:5432/compliance_db')
    
    args = parser.parse_args()
    
    # Load configuration
    with open(args.config, 'r') as f:
        config = yaml.safe_load(f)
    
    # Override with command line arguments
    if args.region:
        config['region'] = args.region
    if args.profile:
        config['profile'] = args.profile
    if args.evidence_bucket:
        config['evidence_bucket'] = args.evidence_bucket
    if args.database_url:
        config['database_url'] = args.database_url
    
    # Validate required configuration
    required = ['evidence_bucket', 'database_url', 'registry_path']
    for key in required:
        if key not in config:
            logger.error(f"Missing required configuration: {key}")
            sys.exit(1)
    
    try:
        runner = ComplianceRunner(config)
        results = runner.run_baseline()
        
        # Print summary
        summary = results['baseline_run']['dashboard']['summary']
        print(f"\n=== BASELINE ASSESSMENT COMPLETE ===")
        print(f"Total Resources: {results['baseline_run']['dashboard']['total_resources']}")
        print(f"Total Findings: {results['baseline_run']['findings_count']}")
        print(f"Pass: {summary['by_status'].get('PASS', 0)}")
        print(f"Fail: {summary['by_status'].get('FAIL', 0)}")
        print(f"Unknown: {summary['by_status'].get('UNKNOWN', 0)}")
        
    except Exception as e:
        logger.error(f"Baseline assessment failed: {e}")
        sys.exit(1)

if __name__ == '__main__':
    main()
    
    def generate_dashboard_data(self, findings: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Generate dashboard data from findings"""
        summary = self.state_storage.get_findings_summary()
        
        # Add additional metrics
        total_controls = len(self.registry.get('controls', []))
        total_resources = len(set(f['resource_arn'] for f in findings))
        
        return {
            'summary': summary,
            'total_controls': total_controls,
            'total_resources': total_resources,
            'generated_at': datetime.utcnow().isoformat()
        }
    
    def run_baseline(self) -> Dict[str, Any]:
        """Run the complete baseline assessment"""
        logger.info("Starting baseline compliance assessment...")
        
        # Collect evidence
        evidence = self.collect_evidence()
        
        # Store evidence
        evidence_key = f"baseline_{datetime.utcnow().strftime('%Y%m%dT%H%M%SZ')}.json"
        self.evidence_storage.write_evidence('baseline', 'all', evidence)
        
        # Evaluate controls
        findings = self.evaluate_controls(evidence)
        
        # Generate dashboard data
        dashboard = self.generate_dashboard_data(findings)
        
        # Save results
        results = {
            'baseline_run': {
                'timestamp': datetime.utcnow().isoformat(),
                'region': self.session.region_name,
                'account_id': self.session.client('sts').get_caller_identity()['Account'],
                'evidence_key': evidence_key,
                'findings_count': len(findings),
                'dashboard': dashboard
            },
            'findings': findings
        }
        
        # Save to file
        results_file = f"baseline_results_{datetime.utcnow().strftime('%Y%m%dT%H%M%SZ')}.json"
        with open(results_file, 'w') as f:
            json.dump(results, f, indent=2, default=str)
        
        # Upload to S3
        s3_key = f"baseline_results_{datetime.utcnow().strftime('%Y%m%dT%H%M%SZ')}.json"
        self.evidence_storage.s3.put_object(
            Bucket=self.evidence_storage.bucket_name,
            Key=s3_key,
            Body=open(results_file, 'rb'),
            ContentType='application/json',
            ServerSideEncryption='AES256'
        )
        
        # Create control slices and publish SNS notification
        try:
            account_id = self.session.client('sts').get_caller_identity()['Account']
            region = self.session.region_name or 'us-east-1'
            
            # Create control slices
            slice_result = self.evidence_storage.create_control_slices(
                findings=findings,
                run_id=datetime.utcnow().strftime('%Y%m%dT%H%M%SZ'),
                account_id=account_id,
                region=region
            )
            
            if 'error' not in slice_result:
                logger.info(f"✅ Created {slice_result['total_controls']} control slice files")
                logger.info(f"📁 Findings prefix: {slice_result['findings_prefix']}")
            else:
                logger.warning(f"⚠️ Control slice creation failed: {slice_result['error']}")
                
        except Exception as e:
            logger.warning(f"⚠️ Failed to create control slices: {e}")
        
        logger.info(f"Baseline assessment completed. Results saved to {results_file}")
        logger.info(f"Dashboard summary: {dashboard['summary']}")
        
        return results

def main():
    parser = argparse.ArgumentParser(description='AWS Live Compliance Baseline Runner')
    parser.add_argument('--config', required=True, help='Path to configuration file')
    parser.add_argument('--region', help='AWS region to assess')
    parser.add_argument('--profile', help='AWS profile to use')
    parser.add_argument('--evidence-bucket', help='S3 bucket for evidence storage')
    parser.add_argument('--database-url', help='PostgreSQL database URL', default='postgresql://username:password@localhost:5432/compliance_db')
    
    args = parser.parse_args()
    
    # Load configuration
    with open(args.config, 'r') as f:
        config = yaml.safe_load(f)
    
    # Override with command line arguments
    if args.region:
        config['region'] = args.region
    if args.profile:
        config['profile'] = args.profile
    if args.evidence_bucket:
        config['evidence_bucket'] = args.evidence_bucket
    if args.database_url:
        config['database_url'] = args.database_url
    
    # Validate required configuration
    required = ['evidence_bucket', 'database_url', 'registry_path']
    for key in required:
        if key not in config:
            logger.error(f"Missing required configuration: {key}")
            sys.exit(1)
    
    try:
        runner = ComplianceRunner(config)
        results = runner.run_baseline()
        
        # Print summary
        summary = results['baseline_run']['dashboard']['summary']
        print(f"\n=== BASELINE ASSESSMENT COMPLETE ===")
        print(f"Total Resources: {results['baseline_run']['dashboard']['total_resources']}")
        print(f"Total Findings: {results['baseline_run']['findings_count']}")
        print(f"Pass: {summary['by_status'].get('PASS', 0)}")
        print(f"Fail: {summary['by_status'].get('FAIL', 0)}")
        print(f"Unknown: {summary['by_status'].get('UNKNOWN', 0)}")
        
    except Exception as e:
        logger.error(f"Baseline assessment failed: {e}")
        sys.exit(1)

if __name__ == '__main__':
    main()