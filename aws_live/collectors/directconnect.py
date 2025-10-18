"""
DirectConnect Collector - Collects connection data
"""
import boto3
import logging
from typing import Dict, Any, List

logger = logging.getLogger(__name__)

class DirectConnectCollector:
    def __init__(self, session: boto3.Session):
        self.session = session
        self.directconnect = session.client('directconnect')
    
    def collect_all(self) -> Dict[str, Any]:
        """Collect all DirectConnect data"""
        try:
            return {
                'directconnect': {
                    'connections': self._collect_connections(),
                    'virtual_interfaces': self._collect_virtual_interfaces()
                }
            }
        except Exception as e:
            logger.error(f"Failed to collect DirectConnect data: {e}")
            return {'directconnect': {'error': str(e)}}
    
    def _collect_connections(self) -> List[Dict[str, Any]]:
        """Collect connections"""
        try:
            response = self.directconnect.describe_connections()
            connections = []
            
            for conn in response.get('connections', []):
                connections.append({
                    'connectionId': conn['connectionId'],
                    'connectionName': conn['connectionName'],
                    'connectionState': conn['connectionState'],
                    'region': conn['region'],
                    'location': conn['location'],
                    'bandwidth': conn['bandwidth'],
                    'vlan': conn['vlan'],
                    'partnerName': conn.get('partnerName', ''),
                    'loaIssueTime': conn.get('loaIssueTime', ''),
                    'lagId': conn.get('lagId', ''),
                    'awsDevice': conn.get('awsDevice', ''),
                    'jumboFrameCapable': conn.get('jumboFrameCapable', False),
                    'awsDeviceV2': conn.get('awsDeviceV2', ''),
                    'hasLogicalRedundancy': conn.get('hasLogicalRedundancy', ''),
                    'tags': conn.get('tags', []),
                    'providerName': conn.get('providerName', ''),
                    'macSecCapable': conn.get('macSecCapable', False),
                    'portEncryptionStatus': conn.get('portEncryptionStatus', ''),
                    'encryptionMode': conn.get('encryptionMode', ''),
                    'macSecKeys': conn.get('macSecKeys', [])
                })
            
            return connections
        except Exception as e:
            logger.error(f"Failed to collect connections: {e}")
            return []
    
    def _collect_virtual_interfaces(self) -> List[Dict[str, Any]]:
        """Collect virtual interfaces"""
        try:
            response = self.directconnect.describe_virtual_interfaces()
            virtual_interfaces = []
            
            for vif in response.get('virtualInterfaces', []):
                virtual_interfaces.append({
                    'virtualInterfaceId': vif['virtualInterfaceId'],
                    'virtualInterfaceName': vif['virtualInterfaceName'],
                    'virtualInterfaceState': vif['virtualInterfaceState'],
                    'virtualInterfaceType': vif['virtualInterfaceType'],
                    'connectionId': vif['connectionId'],
                    'location': vif['location'],
                    'region': vif['region'],
                    'vlan': vif['vlan'],
                    'asn': vif['asn'],
                    'amazonAddress': vif.get('amazonAddress', ''),
                    'customerAddress': vif.get('customerAddress', ''),
                    'addressFamily': vif.get('addressFamily', ''),
                    'virtualInterfaceStatus': vif.get('virtualInterfaceStatus', ''),
                    'customerRouterConfig': vif.get('customerRouterConfig', ''),
                    'mtu': vif.get('mtu', 0),
                    'jumboFrameCapable': vif.get('jumboFrameCapable', False),
                    'virtualGatewayId': vif.get('virtualGatewayId', ''),
                    'directConnectGatewayId': vif.get('directConnectGatewayId', ''),
                    'routeFilterPrefixes': vif.get('routeFilterPrefixes', []),
                    'bgpPeers': vif.get('bgpPeers', []),
                    'tags': vif.get('tags', []),
                    'awsDeviceV2': vif.get('awsDeviceV2', ''),
                    'awsLogicalDeviceId': vif.get('awsLogicalDeviceId', '')
                })
            
            return virtual_interfaces
        except Exception as e:
            logger.error(f"Failed to collect virtual interfaces: {e}")
            return []


