"""
SSM Collector - Collects compliance data from Systems Manager
"""
import boto3
import json
import logging
from datetime import datetime, timezone
from typing import Dict, Any, List

logger = logging.getLogger(__name__)

class SSMCollector:
    def __init__(self, session: boto3.Session):
        self.session = session
        self.ssm = session.client('ssm')
        self.ec2 = session.client('ec2')
    
    def collect_all(self) -> Dict[str, Any]:
        """Collect all SSM compliance data"""
        try:
            return {
                'ssm': {
                    'compliance_summaries': self._collect_compliance_summaries(),
                    'instances': self._collect_managed_instances(),
                    'associations': self._collect_associations(),
                    'patch_compliance': self._collect_patch_compliance(),
                    'maintenance_windows': self._collect_maintenance_windows(),
                    'patch_groups': self._collect_patch_groups(),
                    'inventories': self._collect_inventories()
                }
            }
        except Exception as e:
            logger.error(f"Failed to collect SSM data: {e}")
            return {'ssm': {'error': str(e)}}
    
    def _collect_compliance_summaries(self) -> List[Dict[str, Any]]:
        """Collect compliance summaries for all instances"""
        try:
            paginator = self.ssm.get_paginator('list_compliance_summaries')
            summaries = []
            
            for page in paginator.paginate():
                summaries.extend(page.get('ComplianceSummaryItems', []))
            
            return summaries
        except Exception as e:
            logger.error(f"Failed to collect compliance summaries: {e}")
            return []
    
    def _collect_managed_instances(self) -> List[Dict[str, Any]]:
        """Collect managed instances"""
        try:
            paginator = self.ssm.get_paginator('describe_instance_information')
            instances = []
            
            for page in paginator.paginate():
                instances.extend(page.get('InstanceInformationList', []))
            
            return instances
        except Exception as e:
            logger.error(f"Failed to collect managed instances: {e}")
            return []
    
    def _collect_associations(self) -> List[Dict[str, Any]]:
        """Collect SSM associations"""
        try:
            paginator = self.ssm.get_paginator('list_associations')
            associations = []
            
            for page in paginator.paginate():
                associations.extend(page.get('Associations', []))
            
            return associations
        except Exception as e:
            logger.error(f"Failed to collect associations: {e}")
            return []
    
    def get_compliance_items(self, instance_id: str, compliance_type: str = None) -> List[Dict[str, Any]]:
        """Get compliance items for a specific instance"""
        try:
            kwargs = {'InstanceId': instance_id}
            if compliance_type:
                kwargs['ComplianceType'] = compliance_type
            
            paginator = self.ssm.get_paginator('list_compliance_items')
            items = []
            
            for page in paginator.paginate(**kwargs):
                items.extend(page.get('ComplianceItems', []))
            
            return items
        except Exception as e:
            logger.error(f"Failed to get compliance items for {instance_id}: {e}")
            return []
    
    def check_host_protections(self, instance_id: str) -> Dict[str, Any]:
        """Check host protections (firewall + EDR) for an instance"""
        try:
            # Get compliance items for host protections
            items = self.get_compliance_items(instance_id, 'Compliant')
            
            # Look for our custom compliance document results
            host_protection_items = []
            for item in items:
                if 'host-protections' in item.get('Title', '').lower():
                    try:
                        # Parse the JSON result from our SSM document
                        result = json.loads(item.get('Details', '{}'))
                        host_protection_items.append({
                            'instance_id': instance_id,
                            'firewall_status': result.get('firewall', 'unknown'),
                            'edr_present': result.get('edr_present', 'no'),
                            'compliance_status': item.get('Status', 'Unknown'),
                            'execution_time': item.get('ExecutionTime', ''),
                            'last_execution': item.get('LastExecutionTime', '')
                        })
                    except json.JSONDecodeError:
                        logger.warning(f"Failed to parse host protection result for {instance_id}")
                        continue
            
            return {
                'instance_id': instance_id,
                'host_protections': host_protection_items,
                'total_checks': len(host_protection_items)
            }
            
        except Exception as e:
            logger.error(f"Failed to check host protections for {instance_id}: {e}")
            return {
                'instance_id': instance_id,
                'error': str(e),
                'host_protections': []
            }
    
    def _collect_patch_compliance(self) -> List[Dict[str, Any]]:
        """Collect patch compliance data"""
        try:
            paginator = self.ssm.get_paginator('describe_patch_compliance')
            compliance_data = []
            
            for page in paginator.paginate():
                compliance_data.extend(page.get('PatchComplianceItems', []))
            
            return compliance_data
        except Exception as e:
            logger.error(f"Failed to collect patch compliance: {e}")
            return []
    
    def _collect_maintenance_windows(self) -> List[Dict[str, Any]]:
        """Collect maintenance windows"""
        try:
            paginator = self.ssm.get_paginator('describe_maintenance_windows')
            windows = []
            
            for page in paginator.paginate():
                windows.extend(page.get('WindowIdentities', []))
            
            return windows
        except Exception as e:
            logger.error(f"Failed to collect maintenance windows: {e}")
            return []
    
    def _collect_patch_groups(self) -> List[Dict[str, Any]]:
        """Collect patch groups"""
        try:
            response = self.ssm.describe_patch_groups()
            return response.get('PatchGroups', [])
        except Exception as e:
            logger.error(f"Failed to collect patch groups: {e}")
            return []
    
    def _collect_inventories(self) -> List[Dict[str, Any]]:
        """Collect SSM inventories"""
        try:
            response = self.ssm.get_inventory()
            return response.get('Entities', [])
        except Exception as e:
            logger.error(f"Failed to collect inventories: {e}")
            return []

