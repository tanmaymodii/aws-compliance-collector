"""
CloudWatch Logs Collector - Collects log retention and lifecycle data
"""
import boto3
import logging
from datetime import datetime, timezone
from typing import Dict, Any, List

logger = logging.getLogger(__name__)

class CloudWatchLogsCollector:
    def __init__(self, session: boto3.Session):
        self.session = session
        self.logs = session.client('logs')
        self.s3 = session.client('s3')
    
    def collect_all(self) -> Dict[str, Any]:
        """Collect all CloudWatch Logs data"""
        try:
            return {
                'cloudwatch_logs': {
                    'log_groups': self._collect_log_groups(),
                    'log_streams': self._collect_log_streams(),
                    'retention_policies': self._collect_retention_policies()
                }
            }
        except Exception as e:
            logger.error(f"Failed to collect CloudWatch Logs data: {e}")
            return {'cloudwatch_logs': {'error': str(e)}}
    
    def _collect_log_groups(self) -> List[Dict[str, Any]]:
        """Collect all log groups with retention settings"""
        try:
            paginator = self.logs.get_paginator('describe_log_groups')
            log_groups = []
            
            for page in paginator.paginate():
                for group in page.get('logGroups', []):
                    log_groups.append({
                        'logGroupName': group.get('logGroupName'),
                        'retentionInDays': group.get('retentionInDays'),
                        'creationTime': group.get('creationTime'),
                        'arn': group.get('arn'),
                        'storedBytes': group.get('storedBytes', 0),
                        'kmsKeyId': group.get('kmsKeyId'),
                        'dataProtection': group.get('dataProtection', {}),
                        'logGroupClass': group.get('logGroupClass', 'STANDARD')
                    })
            
            return log_groups
        except Exception as e:
            logger.error(f"Failed to collect log groups: {e}")
            return []
    
    def _collect_log_streams(self) -> List[Dict[str, Any]]:
        """Collect log streams for each log group"""
        try:
            log_groups = self._collect_log_groups()
            all_streams = []
            
            for group in log_groups[:10]:  # Limit to first 10 groups to avoid timeout
                try:
                    paginator = self.logs.get_paginator('describe_log_streams')
                    for page in paginator.paginate(logGroupName=group['logGroupName']):
                        for stream in page.get('logStreams', []):
                            all_streams.append({
                                'logGroupName': group['logGroupName'],
                                'logStreamName': stream.get('logStreamName'),
                                'creationTime': stream.get('creationTime'),
                                'lastEventTime': stream.get('lastEventTime'),
                                'storedBytes': stream.get('storedBytes', 0),
                                'arn': stream.get('arn')
                            })
                except Exception as e:
                    logger.warning(f"Failed to collect streams for {group['logGroupName']}: {e}")
                    continue
            
            return all_streams
        except Exception as e:
            logger.error(f"Failed to collect log streams: {e}")
            return []
    
    def _collect_retention_policies(self) -> List[Dict[str, Any]]:
        """Collect retention policies and lifecycle rules"""
        try:
            log_groups = self._collect_log_groups()
            retention_policies = []
            
            for group in log_groups:
                retention_policies.append({
                    'logGroupName': group['logGroupName'],
                    'retentionInDays': group['retentionInDays'],
                    'meets_365_day_requirement': group.get('retentionInDays', 0) >= 365,
                    'is_permanent': group.get('retentionInDays') is None,
                    'arn': group['arn']
                })
            
            return retention_policies
        except Exception as e:
            logger.error(f"Failed to collect retention policies: {e}")
            return []
    
    def check_log_retention_compliance(self, log_group_name: str) -> Dict[str, Any]:
        """Check if a specific log group meets retention requirements"""
        try:
            response = self.logs.describe_log_groups(
                logGroupNamePrefix=log_group_name
            )
            
            if not response.get('logGroups'):
                return {
                    'log_group_name': log_group_name,
                    'compliance_status': 'UNKNOWN',
                    'reason': 'Log group not found',
                    'retention_days': None
                }
            
            group = response['logGroups'][0]
            retention_days = group.get('retentionInDays')
            
            if retention_days is None:
                # Permanent retention
                return {
                    'log_group_name': log_group_name,
                    'compliance_status': 'PASS',
                    'reason': 'Permanent retention enabled',
                    'retention_days': 'permanent'
                }
            elif retention_days >= 365:
                return {
                    'log_group_name': log_group_name,
                    'compliance_status': 'PASS',
                    'reason': f'Retention set to {retention_days} days (>= 365)',
                    'retention_days': retention_days
                }
            else:
                return {
                    'log_group_name': log_group_name,
                    'compliance_status': 'FAIL',
                    'reason': f'Retention set to {retention_days} days (< 365)',
                    'retention_days': retention_days
                }
                
        except Exception as e:
            logger.error(f"Failed to check log retention for {log_group_name}: {e}")
            return {
                'log_group_name': log_group_name,
                'compliance_status': 'UNKNOWN',
                'reason': f'Error: {str(e)}',
                'retention_days': None
            }
    
    def check_s3_log_lifecycle(self, bucket_name: str) -> Dict[str, Any]:
        """Check S3 lifecycle rules for log buckets"""
        try:
            response = self.s3.get_bucket_lifecycle_configuration(Bucket=bucket_name)
            
            lifecycle_rules = response.get('Rules', [])
            log_lifecycle_rules = []
            
            for rule in lifecycle_rules:
                if 'logs/' in rule.get('Filter', {}).get('Prefix', ''):
                    log_lifecycle_rules.append({
                        'id': rule.get('ID'),
                        'status': rule.get('Status'),
                        'prefix': rule.get('Filter', {}).get('Prefix'),
                        'transitions': rule.get('Transitions', []),
                        'expiration': rule.get('Expiration', {})
                    })
            
            # Check if any rule has 365+ day retention
            meets_requirement = False
            for rule in log_lifecycle_rules:
                for transition in rule.get('transitions', []):
                    if transition.get('Days', 0) >= 365:
                        meets_requirement = True
                        break
                if rule.get('expiration', {}).get('Days', 0) >= 365:
                    meets_requirement = True
                    break
            
            return {
                'bucket_name': bucket_name,
                'lifecycle_rules': log_lifecycle_rules,
                'meets_365_day_requirement': meets_requirement,
                'compliance_status': 'PASS' if meets_requirement else 'FAIL'
            }
            
        except self.s3.exceptions.NoSuchLifecycleConfiguration:
            return {
                'bucket_name': bucket_name,
                'lifecycle_rules': [],
                'meets_365_day_requirement': False,
                'compliance_status': 'FAIL',
                'reason': 'No lifecycle configuration found'
            }
        except Exception as e:
            logger.error(f"Failed to check S3 lifecycle for {bucket_name}: {e}")
            return {
                'bucket_name': bucket_name,
                'error': str(e),
                'compliance_status': 'UNKNOWN'
            }

