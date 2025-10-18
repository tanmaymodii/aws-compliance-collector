#!/usr/bin/env python3
"""
AWS Config Rules Collector
Collects compliance status of AWS Config rules from the FedRAMP conformance pack.
"""
import boto3
import json
import logging
from datetime import datetime
from typing import Dict, List, Any

logger = logging.getLogger(__name__)

class ConfigRulesCollector:
    """Collects AWS Config rules compliance status"""
    
    def __init__(self, session=None):
        self.session = session or boto3.Session()
        self.config_client = self.session.client('config')
    
    def collect_all(self) -> Dict[str, Any]:
        """Collect all Config rules data"""
        try:
            rules = self._collect_rules()
            recorders = self._collect_recorders()
            fedramp_rules = self._collect_fedramp_rules()
            
            # Transform rules array into dictionary format for registry compatibility
            rules_dict = {}
            for rule in rules:
                rule_name = rule.get('ConfigRuleName', '')
                
                # Add status field for registry compatibility
                rule_copy = rule.copy()
                config_state = rule.get('ConfigRuleState', 'UNKNOWN')
                # Map ACTIVE Config rules to COMPLIANT for registry compatibility
                if config_state == 'ACTIVE':
                    rule_copy['status'] = 'COMPLIANT'
                else:
                    rule_copy['status'] = config_state
                
                # Create both original name and simplified name mappings
                rules_dict[rule_name] = rule_copy
                
                # Create simplified name mapping for registry compatibility
                simplified_name = rule_name
                
                # Handle conformance pack rules: "rule-name-conformance-pack-xxxxx" -> "rule-name"
                if '-conformance-pack-' in rule_name:
                    simplified_name = rule_name.split('-conformance-pack-')[0]
                    rules_dict[simplified_name] = rule_copy
                
                # Handle securityhub rules: "securityhub-rule-name-xxxxx" -> "rule-name"
                elif rule_name.startswith('securityhub-'):
                    parts = rule_name.split('-')
                    if len(parts) > 2:
                        # Remove 'securityhub' prefix and any suffix after the main rule name
                        simplified_name = '-'.join(parts[1:])
                        # Remove common suffixes
                        for suffix in ['-conformance-pack-', '-enabled', '-check', '-required']:
                            if suffix in simplified_name:
                                simplified_name = simplified_name.split(suffix)[0]
                        rules_dict[simplified_name] = rule_copy
                
                # Handle other common patterns
                elif rule_name.endswith('-enabled') or rule_name.endswith('-check') or rule_name.endswith('-required'):
                    simplified_name = rule_name.rsplit('-', 1)[0]  # Remove last part
                    rules_dict[simplified_name] = rule_copy
            
            return {
                'config': {
                    'rules': rules,  # Keep original array format
                    'recorders': recorders,
                    'fedramp_rules': fedramp_rules,
                    **rules_dict  # Add dictionary format for registry compatibility
                }
            }
        except Exception as e:
            logger.error(f"Failed to collect Config rules data: {e}")
            return {'config': {'error': str(e)}}
    
    def _collect_rules(self) -> List[Dict[str, Any]]:
        """Collect all Config rules"""
        try:
            rules = []
            paginator = self.config_client.get_paginator('describe_config_rules')
            
            for page in paginator.paginate():
                for rule in page['ConfigRules']:
                    rules.append({
                        'ConfigRuleName': rule['ConfigRuleName'],
                        'ConfigRuleArn': rule['ConfigRuleArn'],
                        'ConfigRuleId': rule['ConfigRuleId'],
                        'ConfigRuleState': rule['ConfigRuleState'],
                        'Source': rule['Source'],
                        'CreatedBy': rule.get('CreatedBy', 'Unknown'),
                        'MaximumExecutionFrequency': rule.get('MaximumExecutionFrequency'),
                        'Scope': rule.get('Scope', {}),
                        'InputParameters': rule.get('InputParameters'),
                        'ConfigRuleEvaluationStatus': rule.get('ConfigRuleEvaluationStatus', {})
                    })
            
            return rules
        except Exception as e:
            logger.error(f"Failed to collect Config rules: {e}")
            return []
    
    def _collect_recorders(self) -> List[Dict[str, Any]]:
        """Collect all Config recorders"""
        try:
            recorders = []
            paginator = self.config_client.get_paginator('describe_configuration_recorders')
            
            for page in paginator.paginate():
                for recorder in page['ConfigurationRecorders']:
                    recorders.append({
                        'name': recorder['name'],
                        'roleARN': recorder.get('roleARN'),
                        'recordingGroup': recorder.get('recordingGroup', {}),
                        'status': recorder.get('status', 'UNKNOWN')
                    })
            
            return recorders
        except Exception as e:
            logger.error(f"Failed to collect Config recorders: {e}")
            return []
    
    def _collect_fedramp_rules(self) -> Dict[str, Any]:
        """Collect FedRAMP conformance pack rules"""
        try:
            # Get organization conformance packs
            org_packs = []
            try:
                paginator = self.config_client.get_paginator('describe_organization_conformance_packs')
                for page in paginator.paginate():
                    org_packs.extend(page['OrganizationConformancePacks'])
            except Exception as e:
                logger.warning(f"Could not get organization conformance packs: {e}")
            
            # Get account conformance packs
            account_packs = []
            try:
                paginator = self.config_client.get_paginator('describe_conformance_packs')
                for page in paginator.paginate():
                    account_packs.extend(page['ConformancePacks'])
            except Exception as e:
                logger.warning(f"Could not get account conformance packs: {e}")
            
            # Find FedRAMP conformance pack
            fedramp_pack = None
            for pack in org_packs + account_packs:
                if 'fedramp' in pack['ConformancePackName'].lower():
                    fedramp_pack = pack
                    break
            
            if not fedramp_pack:
                return {'error': 'FedRAMP conformance pack not found'}
            
            # Get conformance pack compliance details
            compliance_details = []
            try:
                paginator = self.config_client.get_paginator('get_conformance_pack_compliance_details')
                for page in paginator.paginate(ConformancePackName=fedramp_pack['ConformancePackName']):
                    compliance_details.extend(page['ConformancePackRuleEvaluationResults'])
            except Exception as e:
                logger.warning(f"Could not get conformance pack compliance details: {e}")
            
            return {
                'conformance_pack_name': fedramp_pack['ConformancePackName'],
                'conformance_pack_arn': fedramp_pack['ConformancePackArn'],
                'status': fedramp_pack['ConformancePackStatus'],
                'created_time': fedramp_pack.get('CreatedTime'),
                'last_updated_time': fedramp_pack.get('LastUpdatedTime'),
                'compliance_details': compliance_details
            }
        except Exception as e:
            logger.error(f"Failed to collect FedRAMP conformance pack data: {e}")
            return {'error': str(e)}
    
    def is_fedramp_rule(self, rule_name: str) -> bool:
        """Check if a rule is part of the FedRAMP conformance pack"""
        fedramp_rules = [
            'config-recorder-enabled',
            'cloudtrail-enabled',
            'cloudtrail-log-file-validation-enabled',
            'vpc-flow-logs-enabled',
            'root-account-hardware-mfa-enabled',
            'iam-password-policy',
            'iam-user-mfa-enabled',
            'access-keys-rotated',
            'iam-user-unused-credentials-check',
            'iam-policy-no-statements-with-admin-access',
            's3-bucket-server-side-encryption-enabled',
            's3-bucket-public-read-prohibited',
            's3-bucket-versioning-enabled',
            'kms-key-rotation-enabled',
            'ec2-ebs-encryption-by-default',
            'approved-amis-by-id',
            'rds-storage-encrypted',
            'rds-instance-public-access-check',
            'rds-backup-enabled',
            'guardduty-enabled-centralized',
            'guardduty-non-archived-findings',
            'securityhub-enabled',
            'cloudwatch-alarm-action-check',
            'autoscaling-group-elb-healthcheck-required',
            'beanstalk-enhanced-health-reporting-enabled',
            'ec2-instances-in-vpc',
            'ec2-instance-profile-attached',
            'ec2-instance-detailed-monitoring-enabled',
            'ec2-instance-managed-by-systems-manager',
            'ec2-managedinstance-association-compliance-status-check',
            'ec2-managedinstance-patch-compliance-status-check',
            'elastic-beanstalk-managed-updates-enabled',
            'ssm-document-not-public',
            'aurora-resources-protected-by-backup-plan',
            'dynamodb-resources-protected-by-backup-plan',
            'efs-resources-protected-by-backup-plan',
            'fsx-resources-protected-by-backup-plan',
            'db-instance-backup-enabled',
            'rds-cluster-multi-az-enabled',
            'rds-multi-az-support',
            'rds-instance-deletion-protection-enabled',
            'rds-enhanced-monitoring-enabled',
            'rds-snapshot-encrypted',
            'rds-snapshots-public-prohibited',
            'redshift-backup-enabled',
            'dynamodb-pitr-enabled',
            'elasticache-redis-cluster-automatic-backup-check',
            's3-default-encryption-kms',
            's3-bucket-ssl-requests-only',
            's3-bucket-logging-enabled',
            's3-bucket-replication-enabled',
            's3-bucket-default-lock-enabled',
            's3-account-level-public-access-blocks-periodic',
            's3-bucket-level-public-access-prohibited',
            's3-bucket-public-write-prohibited',
            'encrypted-volumes',
            'ebs-snapshot-public-restorable-check',
            'ec2-instance-no-public-ip',
            'ec2-imdsv2-check',
            'ec2-stopped-instance',
            'ec2-volume-inuse-check',
            'ebs-optimized-instance',
            'vpc-default-security-group-closed',
            'vpc-sg-open-only-to-authorized-ports',
            'subnet-auto-assign-public-ip-disabled',
            'no-unrestricted-route-to-igw',
            'vpc-vpn-2-tunnels-up',
            'elb-tls-https-listeners-only',
            'elb-cross-zone-load-balancing-enabled',
            'elb-deletion-protection-enabled',
            'elbv2-acm-certificate-required',
            'alb-http-to-https-redirection-check',
            'alb-waf-enabled',
            'api-gw-associated-with-waf',
            'api-gw-cache-enabled-and-encrypted',
            'api-gw-ssl-enabled',
            'lambda-inside-vpc',
            'lambda-function-public-access-prohibited',
            'lambda-concurrency-check',
            'lambda-dlq-check',
            'efs-encrypted-check',
            'elasticsearch-encrypted-at-rest',
            'elasticsearch-in-vpc-only',
            'elasticsearch-logs-to-cloudwatch',
            'elasticsearch-node-to-node-encryption-check',
            'opensearch-logs-to-cloudwatch',
            'redshift-cluster-kms-enabled',
            'redshift-cluster-public-access-check',
            'redshift-require-tls-ssl',
            'redshift-cluster-configuration-check',
            'dms-replication-not-public',
            'dynamodb-throughput-limit-check',
            'dynamodb-autoscaling-enabled',
            'sagemaker-notebook-no-direct-internet-access',
            'sagemaker-notebook-instance-kms-key-configured',
            'sagemaker-endpoint-configuration-kms-key-configured',
            'sns-encrypted-kms',
            'kms-cmk-not-scheduled-for-deletion',
            'iam-customer-policy-blocked-kms-actions',
            'iam-inline-policy-blocked-kms-actions',
            'autoscaling-launch-config-public-ip-disabled',
            'codebuild-project-envvar-awscred-check',
            'codebuild-project-logging-enabled',
            'codebuild-project-source-repo-url-check',
            'ecs-task-definition-memory-hard-limit',
            'ecs-task-definition-user-for-host-mode-check',
            'emr-master-no-public-ip',
            'cloud-trail-cloud-watch-logs-enabled',
            'cloud-trail-encryption-enabled',
            'cloudtrail-s3-dataevents-enabled',
            'multi-region-cloudtrail-enabled',
            'cloudwatch-log-group-encrypted',
            'cw-loggroup-retention-period-check',
            'api-gw-execution-logging-enabled',
            'elb-logging-enabled',
            'rds-logging-enabled',
            'wafv2-logging-enabled'
        ]
        
        return rule_name in fedramp_rules

if __name__ == '__main__':
    # Test the collector
    collector = ConfigRulesCollector()
    result = collector.collect_fedramp_rules()
    print(json.dumps(result, indent=2, default=str))





