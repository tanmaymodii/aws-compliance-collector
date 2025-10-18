"""
AWS Backup Collector - Collects backup plan data
"""
import boto3
import logging
from typing import Dict, Any, List

logger = logging.getLogger(__name__)

class BackupCollector:
    def __init__(self, session: boto3.Session):
        self.session = session
        self.backup = session.client('backup')
    
    def collect_all(self) -> Dict[str, Any]:
        """Collect all Backup data"""
        try:
            return {
                'backup': {
                    'backup_plans': self._collect_backup_plans(),
                    'backup_vaults': self._collect_backup_vaults(),
                    'backup_jobs': self._collect_backup_jobs()
                }
            }
        except Exception as e:
            logger.error(f"Failed to collect Backup data: {e}")
            return {'backup': {'error': str(e)}}
    
    def _collect_backup_plans(self) -> List[Dict[str, Any]]:
        """Collect backup plans"""
        try:
            response = self.backup.list_backup_plans()
            backup_plans = []
            
            for plan in response.get('BackupPlansList', []):
                try:
                    # Get detailed backup plan info
                    detail = self.backup.get_backup_plan(BackupPlanId=plan['BackupPlanId'])
                    plan_detail = detail.get('BackupPlan', {})
                    
                    backup_plans.append({
                        'BackupPlanId': plan['BackupPlanId'],
                        'BackupPlanName': plan['BackupPlanName'],
                        'CreationDate': plan['CreationDate'],
                        'LastExecutionDate': plan.get('LastExecutionDate', ''),
                        'VersionId': plan['VersionId'],
                        'CreatorRequestId': plan.get('CreatorRequestId', ''),
                        'Rules': plan_detail.get('Rules', []),
                        'AdvancedBackupSettings': plan_detail.get('AdvancedBackupSettings', []),
                        'Tags': plan.get('Tags', {})
                    })
                except Exception as e:
                    logger.warning(f"Failed to get backup plan details for {plan['BackupPlanId']}: {e}")
                    continue
            
            return backup_plans
        except Exception as e:
            logger.error(f"Failed to collect backup plans: {e}")
            return []
    
    def _collect_backup_vaults(self) -> List[Dict[str, Any]]:
        """Collect backup vaults"""
        try:
            response = self.backup.list_backup_vaults()
            backup_vaults = []
            
            for vault in response.get('BackupVaultList', []):
                try:
                    # Get detailed backup vault info
                    detail = self.backup.describe_backup_vault(BackupVaultName=vault['BackupVaultName'])
                    
                    backup_vaults.append({
                        'BackupVaultName': vault['BackupVaultName'],
                        'BackupVaultArn': vault['BackupVaultArn'],
                        'CreationDate': vault['CreationDate'],
                        'EncryptionKeyArn': vault.get('EncryptionKeyArn', ''),
                        'CreatorRequestId': vault.get('CreatorRequestId', ''),
                        'NumberOfRecoveryPoints': vault.get('NumberOfRecoveryPoints', 0),
                        'Locked': detail.get('Locked', False),
                        'MinRetentionDays': detail.get('MinRetentionDays', 0),
                        'MaxRetentionDays': detail.get('MaxRetentionDays', 0),
                        'LockDate': detail.get('LockDate', ''),
                        'LockState': detail.get('LockState', ''),
                        'Tags': vault.get('Tags', {})
                    })
                except Exception as e:
                    logger.warning(f"Failed to get backup vault details for {vault['BackupVaultName']}: {e}")
                    continue
            
            return backup_vaults
        except Exception as e:
            logger.error(f"Failed to collect backup vaults: {e}")
            return []
    
    def _collect_backup_jobs(self) -> List[Dict[str, Any]]:
        """Collect backup jobs"""
        try:
            response = self.backup.list_backup_jobs()
            backup_jobs = []
            
            for job in response.get('BackupJobs', []):
                backup_jobs.append({
                    'BackupJobId': job['BackupJobId'],
                    'BackupVaultName': job['BackupVaultName'],
                    'ResourceArn': job['ResourceArn'],
                    'CreationDate': job['CreationDate'],
                    'CompletionDate': job.get('CompletionDate', ''),
                    'State': job['State'],
                    'StatusMessage': job.get('StatusMessage', ''),
                    'PercentDone': job.get('PercentDone', ''),
                    'BackupSizeInBytes': job.get('BackupSizeInBytes', 0),
                    'IamRoleArn': job.get('IamRoleArn', ''),
                    'CreatedBy': job.get('CreatedBy', {}),
                    'ResourceType': job.get('ResourceType', ''),
                    'RecoveryPointArn': job.get('RecoveryPointArn', ''),
                    'BackupPlanId': job.get('BackupPlanId', ''),
                    'BackupRuleId': job.get('BackupRuleId', ''),
                    'StartBy': job.get('StartBy', ''),
                    'AccountId': job.get('AccountId', ''),
                    'Region': job.get('Region', '')
                })
            
            return backup_jobs
        except Exception as e:
            logger.error(f"Failed to collect backup jobs: {e}")
            return []


