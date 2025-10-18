"""
Redshift Collector - Collects cluster data
"""
import boto3
import logging
from typing import Dict, Any, List

logger = logging.getLogger(__name__)

class RedshiftCollector:
    def __init__(self, session: boto3.Session):
        self.session = session
        self.redshift = session.client('redshift')
    
    def collect_all(self) -> Dict[str, Any]:
        """Collect all Redshift data"""
        try:
            return {
                'redshift': {
                    'clusters': self._collect_clusters()
                }
            }
        except Exception as e:
            logger.error(f"Failed to collect Redshift data: {e}")
            return {'redshift': {'error': str(e)}}
    
    def _collect_clusters(self) -> List[Dict[str, Any]]:
        """Collect clusters"""
        try:
            response = self.redshift.describe_clusters()
            clusters = []
            
            for cluster in response.get('Clusters', []):
                clusters.append({
                    'ClusterIdentifier': cluster['ClusterIdentifier'],
                    'NodeType': cluster['NodeType'],
                    'ClusterStatus': cluster['ClusterStatus'],
                    'ClusterAvailabilityStatus': cluster.get('ClusterAvailabilityStatus', ''),
                    'MasterUsername': cluster['MasterUsername'],
                    'DBName': cluster.get('DBName', ''),
                    'Endpoint': cluster.get('Endpoint', {}),
                    'ClusterCreateTime': cluster.get('ClusterCreateTime', ''),
                    'AutomatedSnapshotRetentionPeriod': cluster.get('AutomatedSnapshotRetentionPeriod', 0),
                    'ManualSnapshotRetentionPeriod': cluster.get('ManualSnapshotRetentionPeriod', 0),
                    'ClusterSecurityGroups': cluster.get('ClusterSecurityGroups', []),
                    'VpcSecurityGroups': cluster.get('VpcSecurityGroups', []),
                    'ClusterSubnetGroupName': cluster.get('ClusterSubnetGroupName', ''),
                    'VpcId': cluster.get('VpcId', ''),
                    'AvailabilityZone': cluster.get('AvailabilityZone', ''),
                    'PreferredMaintenanceWindow': cluster.get('PreferredMaintenanceWindow', ''),
                    'PendingModifiedValues': cluster.get('PendingModifiedValues', {}),
                    'ClusterVersion': cluster.get('ClusterVersion', ''),
                    'AllowVersionUpgrade': cluster.get('AllowVersionUpgrade', False),
                    'NumberOfNodes': cluster.get('NumberOfNodes', 0),
                    'PubliclyAccessible': cluster.get('PubliclyAccessible', False),
                    'Encrypted': cluster.get('Encrypted', False),
                    'RequireSSL': cluster.get('RequireSSL', False),
                    'Tags': cluster.get('Tags', [])
                })
            
            return clusters
        except Exception as e:
            logger.error(f"Failed to collect clusters: {e}")
            return []


