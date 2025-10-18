"""
Config Aggregator Integration - Centralized configuration data collection
"""
import boto3
import logging
from datetime import datetime, timezone
from typing import Dict, Any, List, Optional

logger = logging.getLogger(__name__)

class ConfigAggregatorIntegration:
    def __init__(self, session: boto3.Session, aggregator_name: str = 'OrganizationConfigAggregator'):
        self.session = session
        self.config = session.client('config')
        self.aggregator_name = aggregator_name
    
    def get_aggregator_status(self) -> Dict[str, Any]:
        """Get the status of the Config aggregator"""
        try:
            response = self.config.describe_configuration_aggregators(
                ConfigurationAggregatorNames=[self.aggregator_name]
            )
            
            if not response.get('ConfigurationAggregators'):
                return {
                    'exists': False,
                    'error': 'Aggregator not found'
                }
            
            aggregator = response['ConfigurationAggregators'][0]
            
            return {
                'exists': True,
                'name': aggregator['ConfigurationAggregatorName'],
                'arn': aggregator['ConfigurationAggregatorArn'],
                'status': aggregator.get('ConfigurationAggregatorStatus', {}),
                'creation_time': aggregator.get('CreationTime'),
                'last_updated_time': aggregator.get('LastUpdatedTime'),
                'organization_aggregation_source': aggregator.get('OrganizationAggregationSource', {}),
                'account_aggregation_sources': aggregator.get('AccountAggregationSources', [])
            }
            
        except Exception as e:
            logger.error(f"Failed to get aggregator status: {e}")
            return {
                'exists': False,
                'error': str(e)
            }
    
    def get_aggregated_compliance_by_config_rule(self, config_rule_name: str) -> List[Dict[str, Any]]:
        """Get compliance data for a specific config rule across all accounts"""
        try:
            response = self.config.get_aggregate_compliance_details_by_config_rule(
                ConfigurationAggregatorName=self.aggregator_name,
                ConfigRuleName=config_rule_name,
                ComplianceType='NON_COMPLIANT'  # Get non-compliant resources
            )
            
            compliance_details = []
            for detail in response.get('AggregateEvaluationResults', []):
                compliance_details.append({
                    'account_id': detail.get('AccountId'),
                    'aws_region': detail.get('AwsRegion'),
                    'compliance_type': detail.get('ComplianceType'),
                    'evaluation_result_identifier': detail.get('EvaluationResultIdentifier', {}),
                    'result_recorded_time': detail.get('ResultRecordedTime'),
                    'config_rule_invoked_time': detail.get('ConfigRuleInvokedTime'),
                    'annotation': detail.get('Annotation', '')
                })
            
            return compliance_details
            
        except Exception as e:
            logger.error(f"Failed to get aggregated compliance for rule {config_rule_name}: {e}")
            return []
    
    def get_aggregated_compliance_by_resource(self, resource_type: str, resource_id: str) -> List[Dict[str, Any]]:
        """Get compliance data for a specific resource across all accounts"""
        try:
            response = self.config.get_aggregate_compliance_details_by_config_rule(
                ConfigurationAggregatorName=self.aggregator_name,
                ResourceType=resource_type,
                ResourceId=resource_id
            )
            
            compliance_details = []
            for detail in response.get('AggregateEvaluationResults', []):
                compliance_details.append({
                    'account_id': detail.get('AccountId'),
                    'aws_region': detail.get('AwsRegion'),
                    'compliance_type': detail.get('ComplianceType'),
                    'evaluation_result_identifier': detail.get('EvaluationResultIdentifier', {}),
                    'result_recorded_time': detail.get('ResultRecordedTime'),
                    'config_rule_invoked_time': detail.get('ConfigRuleInvokedTime'),
                    'annotation': detail.get('Annotation', '')
                })
            
            return compliance_details
            
        except Exception as e:
            logger.error(f"Failed to get aggregated compliance for resource {resource_type}/{resource_id}: {e}")
            return []
    
    def get_aggregated_resource_inventory(self, resource_type: str = None) -> List[Dict[str, Any]]:
        """Get aggregated resource inventory"""
        try:
            kwargs = {
                'ConfigurationAggregatorName': self.aggregator_name
            }
            
            if resource_type:
                kwargs['ResourceType'] = resource_type
            
            response = self.config.get_aggregate_resource_config(
                **kwargs
            )
            
            resources = []
            for resource in response.get('ConfigurationItems', []):
                resources.append({
                    'account_id': resource.get('AccountId'),
                    'aws_region': resource.get('AwsRegion'),
                    'resource_type': resource.get('ResourceType'),
                    'resource_id': resource.get('ResourceId'),
                    'resource_name': resource.get('ResourceName'),
                    'arn': resource.get('ARN'),
                    'configuration': resource.get('Configuration', {}),
                    'configuration_item_status': resource.get('ConfigurationItemStatus'),
                    'configuration_item_capture_time': resource.get('ConfigurationItemCaptureTime'),
                    'configuration_state_id': resource.get('ConfigurationStateId'),
                    'tags': resource.get('Tags', {})
                })
            
            return resources
            
        except Exception as e:
            logger.error(f"Failed to get aggregated resource inventory: {e}")
            return []
    
    def get_aggregated_compliance_summary(self) -> Dict[str, Any]:
        """Get compliance summary across all accounts"""
        try:
            response = self.config.get_aggregate_compliance_summary_by_config_rules(
                ConfigurationAggregatorName=self.aggregator_name
            )
            
            summary = {
                'group_by_key': response.get('GroupByKey'),
                'total_count': response.get('TotalCount', 0),
                'compliance_summary': response.get('ComplianceSummary', {}),
                'timestamp': datetime.now(timezone.utc).isoformat()
            }
            
            return summary
            
        except Exception as e:
            logger.error(f"Failed to get aggregated compliance summary: {e}")
            return {'error': str(e)}
    
    def list_aggregated_config_rules(self) -> List[Dict[str, Any]]:
        """List all config rules across all accounts"""
        try:
            response = self.config.describe_aggregate_compliance_by_config_rules(
                ConfigurationAggregatorName=self.aggregator_name
            )
            
            config_rules = []
            for rule in response.get('AggregateComplianceByConfigRules', []):
                config_rules.append({
                    'config_rule_name': rule.get('ConfigRuleName'),
                    'compliance': rule.get('Compliance', {}),
                    'account_id': rule.get('AccountId'),
                    'aws_region': rule.get('AwsRegion')
                })
            
            return config_rules
            
        except Exception as e:
            logger.error(f"Failed to list aggregated config rules: {e}")
            return []
    
    def get_organization_compliance_by_rule(self, rule_name: str) -> Dict[str, Any]:
        """Get organization-wide compliance for a specific rule"""
        try:
            # Get compliance details
            compliance_details = self.get_aggregated_compliance_by_config_rule(rule_name)
            
            # Count by compliance type
            compliance_counts = {}
            for detail in compliance_details:
                compliance_type = detail['compliance_type']
                compliance_counts[compliance_type] = compliance_counts.get(compliance_type, 0) + 1
            
            # Get unique accounts and regions
            accounts = set(detail['account_id'] for detail in compliance_details)
            regions = set(detail['aws_region'] for detail in compliance_details)
            
            return {
                'rule_name': rule_name,
                'total_evaluations': len(compliance_details),
                'compliance_counts': compliance_counts,
                'affected_accounts': list(accounts),
                'affected_regions': list(regions),
                'account_count': len(accounts),
                'region_count': len(regions),
                'timestamp': datetime.now(timezone.utc).isoformat()
            }
            
        except Exception as e:
            logger.error(f"Failed to get organization compliance for rule {rule_name}: {e}")
            return {'error': str(e)}
    
    def create_aggregator(self, role_arn: str, all_aws_regions: bool = True) -> bool:
        """Create the organization config aggregator"""
        try:
            kwargs = {
                'ConfigurationAggregatorName': self.aggregator_name,
                'OrganizationAggregationSource': {
                    'RoleArn': role_arn,
                    'AllAwsRegions': all_aws_regions
                }
            }
            
            self.config.put_configuration_aggregator(**kwargs)
            logger.info(f"Created config aggregator {self.aggregator_name}")
            return True
            
        except Exception as e:
            logger.error(f"Failed to create config aggregator: {e}")
            return False
    
    def delete_aggregator(self) -> bool:
        """Delete the organization config aggregator"""
        try:
            self.config.delete_configuration_aggregator(
                ConfigurationAggregatorName=self.aggregator_name
            )
            logger.info(f"Deleted config aggregator {self.aggregator_name}")
            return True
            
        except Exception as e:
            logger.error(f"Failed to delete config aggregator: {e}")
            return False

