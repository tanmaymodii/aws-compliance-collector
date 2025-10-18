"""
RDS Collector - Gathers RDS-related evidence for compliance checks
"""
import boto3
import json
from datetime import datetime
from typing import Dict, Any, Optional
import logging

logger = logging.getLogger(__name__)

class RDSCollector:
    def __init__(self, session: boto3.Session):
        self.rds = session.client('rds')
        self.config = session.client('config')
        
    def collect_instances(self) -> Dict[str, Any]:
        """Collect RDS instances with encryption and backup information"""
        try:
            instances = []
            response = self.rds.describe_db_instances()
            
            for instance in response.get('DBInstances', []):
                instance_data = {
                    "DBInstanceIdentifier": instance['DBInstanceIdentifier'],
                    "DBInstanceClass": instance['DBInstanceClass'],
                    "Engine": instance['Engine'],
                    "EngineVersion": instance['EngineVersion'],
                    "DBInstanceStatus": instance['DBInstanceStatus'],
                    "MasterUsername": instance['MasterUsername'],
                    "AllocatedStorage": instance['AllocatedStorage'],
                    "StorageType": instance['StorageType'],
                    "StorageEncrypted": instance.get('StorageEncrypted', False),
                    "KmsKeyId": instance.get('KmsKeyId'),
                    "PubliclyAccessible": instance.get('PubliclyAccessible', False),
                    "BackupRetentionPeriod": instance.get('BackupRetentionPeriod', 0),
                    "PreferredBackupWindow": instance.get('PreferredBackupWindow'),
                    "PreferredMaintenanceWindow": instance.get('PreferredMaintenanceWindow'),
                    "VpcSecurityGroups": instance.get('VpcSecurityGroups', []),
                    "DBSubnetGroup": instance.get('DBSubnetGroup', {}),
                    "AvailabilityZone": instance.get('AvailabilityZone'),
                    "MultiAZ": instance.get('MultiAZ', False),
                    "DBParameterGroups": instance.get('DBParameterGroups', []),
                    "Tags": instance.get('TagList', [])
                }
                instances.append(instance_data)
            
            return {
                "instances": instances,
                "timestamp": datetime.utcnow().isoformat(),
                "region": self.rds.meta.region_name
            }
        except Exception as e:
            logger.error(f"Failed to collect RDS instances: {e}")
            return {"error": str(e), "timestamp": datetime.utcnow().isoformat()}
    
    def collect_snapshots(self) -> Dict[str, Any]:
        """Collect RDS snapshots with encryption information"""
        try:
            snapshots = []
            response = self.rds.describe_db_snapshots()
            
            for snapshot in response.get('DBSnapshots', []):
                snapshot_data = {
                    "DBSnapshotIdentifier": snapshot['DBSnapshotIdentifier'],
                    "DBInstanceIdentifier": snapshot['DBInstanceIdentifier'],
                    "SnapshotCreateTime": snapshot['SnapshotCreateTime'].isoformat(),
                    "Engine": snapshot['Engine'],
                    "AllocatedStorage": snapshot['AllocatedStorage'],
                    "Status": snapshot['Status'],
                    "Port": snapshot.get('Port'),
                    "AvailabilityZone": snapshot.get('AvailabilityZone'),
                    "VpcId": snapshot.get('VpcId'),
                    "Encrypted": snapshot.get('Encrypted', False),
                    "KmsKeyId": snapshot.get('KmsKeyId'),
                    "Tags": snapshot.get('TagList', [])
                }
                snapshots.append(snapshot_data)
            
            return {
                "snapshots": snapshots,
                "timestamp": datetime.utcnow().isoformat(),
                "region": self.rds.meta.region_name
            }
        except Exception as e:
            logger.error(f"Failed to collect RDS snapshots: {e}")
            return {"error": str(e), "timestamp": datetime.utcnow().isoformat()}
    
    def collect_all(self) -> Dict[str, Any]:
        """Collect all RDS evidence"""
        return {
            "rds": {
                **self.collect_instances(),
                **self.collect_snapshots()
            }
        }

