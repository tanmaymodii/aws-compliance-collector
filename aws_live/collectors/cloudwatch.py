"""
CloudWatch Collector - Collects CloudWatch alarms and metrics
"""
import boto3
import logging
from datetime import datetime, timezone, timedelta
from typing import Dict, Any, List

logger = logging.getLogger(__name__)

class CloudWatchCollector:
    def __init__(self, session: boto3.Session):
        self.session = session
        self.cloudwatch = session.client('cloudwatch')
    
    def collect_all(self) -> Dict[str, Any]:
        """Collect all CloudWatch data"""
        try:
            return {
                'cloudwatch': {
                    'alarms': self._collect_alarms(),
                    'metrics': self._collect_metrics()
                }
            }
        except Exception as e:
            logger.error(f"Failed to collect CloudWatch data: {e}")
            return {'cloudwatch': {'error': str(e)}}
    
    def _collect_alarms(self) -> List[Dict[str, Any]]:
        """Collect all CloudWatch alarms"""
        try:
            paginator = self.cloudwatch.get_paginator('describe_alarms')
            alarms = []
            
            for page in paginator.paginate():
                for alarm in page.get('MetricAlarms', []):
                    alarms.append({
                        'AlarmName': alarm.get('AlarmName'),
                        'AlarmArn': alarm.get('AlarmArn'),
                        'AlarmDescription': alarm.get('AlarmDescription'),
                        'StateValue': alarm.get('StateValue'),
                        'StateReason': alarm.get('StateReason'),
                        'StateUpdatedTimestamp': alarm.get('StateUpdatedTimestamp'),
                        'MetricName': alarm.get('MetricName'),
                        'Namespace': alarm.get('Namespace'),
                        'Statistic': alarm.get('Statistic'),
                        'Threshold': alarm.get('Threshold'),
                        'ComparisonOperator': alarm.get('ComparisonOperator'),
                        'EvaluationPeriods': alarm.get('EvaluationPeriods'),
                        'Period': alarm.get('Period'),
                        'ActionsEnabled': alarm.get('ActionsEnabled'),
                        'AlarmActions': alarm.get('AlarmActions', []),
                        'OKActions': alarm.get('OKActions', []),
                        'InsufficientDataActions': alarm.get('InsufficientDataActions', [])
                    })
            
            return alarms
        except Exception as e:
            logger.error(f"Failed to collect CloudWatch alarms: {e}")
            return []
    
    def _collect_metrics(self) -> List[Dict[str, Any]]:
        """Collect CloudWatch metrics"""
        try:
            # Get metrics from the last 24 hours
            end_time = datetime.now(timezone.utc)
            start_time = end_time - timedelta(days=1)
            
            # List available metrics
            paginator = self.cloudwatch.get_paginator('list_metrics')
            metrics = []
            
            for page in paginator.paginate():
                for metric in page.get('Metrics', []):
                    metrics.append({
                        'MetricName': metric.get('MetricName'),
                        'Namespace': metric.get('Namespace'),
                        'Dimensions': metric.get('Dimensions', []),
                        'LastActivity': metric.get('LastActivity')
                    })
            
            return metrics
        except Exception as e:
            logger.error(f"Failed to collect CloudWatch metrics: {e}")
            return []


