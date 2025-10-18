"""
DynamoDB Collector - Collects DynamoDB tables and their configurations
"""
import boto3
import logging
from typing import Dict, Any, List

logger = logging.getLogger(__name__)

class DynamoDBCollector:
    def __init__(self, session: boto3.Session):
        self.session = session
        self.dynamodb = session.client('dynamodb')
    
    def collect_all(self) -> Dict[str, Any]:
        """Collect all DynamoDB data"""
        try:
            return {
                'dynamodb': {
                    'tables': self._collect_tables(),
                    'backups': self._collect_backups()
                }
            }
        except Exception as e:
            logger.error(f"Failed to collect DynamoDB data: {e}")
            return {'dynamodb': {'error': str(e)}}
    
    def _collect_tables(self) -> List[Dict[str, Any]]:
        """Collect all DynamoDB tables"""
        try:
            paginator = self.dynamodb.get_paginator('list_tables')
            tables = []
            
            for page in paginator.paginate():
                for table_name in page.get('TableNames', []):
                    try:
                        # Get table description
                        table_info = self.dynamodb.describe_table(TableName=table_name)
                        table = table_info.get('Table', {})
                        
                        # Get table attributes
                        table_attributes = {
                            'TableName': table.get('TableName'),
                            'TableArn': table.get('TableArn'),
                            'TableStatus': table.get('TableStatus'),
                            'CreationDateTime': table.get('CreationDateTime'),
                            'ItemCount': table.get('ItemCount', 0),
                            'TableSizeBytes': table.get('TableSizeBytes', 0),
                            'BillingModeSummary': table.get('BillingModeSummary', {}),
                            'KeySchema': table.get('KeySchema', []),
                            'AttributeDefinitions': table.get('AttributeDefinitions', []),
                            'GlobalSecondaryIndexes': table.get('GlobalSecondaryIndexes', []),
                            'LocalSecondaryIndexes': table.get('LocalSecondaryIndexes', []),
                            'StreamSpecification': table.get('StreamSpecification', {}),
                            'SSEDescription': table.get('SSEDescription', {}),
                            'PointInTimeRecoveryDescription': table.get('PointInTimeRecoveryDescription', {}),
                            'ContinuousBackupsDescription': table.get('ContinuousBackupsDescription', {}),
                            'TableClass': table.get('TableClass', 'STANDARD'),
                            'DeletionProtectionEnabled': table.get('DeletionProtectionEnabled', False)
                        }
                        
                        # Get backup settings
                        try:
                            backup_settings = self.dynamodb.describe_backup_settings(TableName=table_name)
                            table_attributes['BackupSettings'] = backup_settings.get('BackupSettings', {})
                        except Exception as e:
                            logger.warning(f"Failed to get backup settings for table {table_name}: {e}")
                            table_attributes['BackupSettings'] = {}
                        
                        # Get auto scaling settings
                        try:
                            auto_scaling = self.dynamodb.describe_table_auto_scaling(TableName=table_name)
                            table_attributes['AutoScalingDescription'] = auto_scaling.get('TableAutoScalingDescription', {})
                        except Exception as e:
                            logger.warning(f"Failed to get auto scaling settings for table {table_name}: {e}")
                            table_attributes['AutoScalingDescription'] = {}
                        
                        tables.append(table_attributes)
                        
                    except Exception as e:
                        logger.warning(f"Failed to describe table {table_name}: {e}")
                        tables.append({'TableName': table_name, 'error': str(e)})
            
            return tables
        except Exception as e:
            logger.error(f"Failed to collect DynamoDB tables: {e}")
            return []
    
    def _collect_backups(self) -> List[Dict[str, Any]]:
        """Collect DynamoDB backups"""
        try:
            paginator = self.dynamodb.get_paginator('list_backups')
            backups = []
            
            for page in paginator.paginate():
                for backup in page.get('BackupSummaries', []):
                    backups.append({
                        'BackupName': backup.get('BackupName'),
                        'BackupArn': backup.get('BackupArn'),
                        'TableName': backup.get('TableName'),
                        'TableArn': backup.get('TableArn'),
                        'BackupStatus': backup.get('BackupStatus'),
                        'BackupCreationDateTime': backup.get('BackupCreationDateTime'),
                        'BackupSizeBytes': backup.get('BackupSizeBytes', 0)
                    })
            
            return backups
        except Exception as e:
            logger.error(f"Failed to collect DynamoDB backups: {e}")
            return []


