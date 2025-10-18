"""
VPC Collector - Collects VPC and VPN data
"""
import boto3
import logging
from typing import Dict, Any, List

logger = logging.getLogger(__name__)

class VPCCollector:
    def __init__(self, session: boto3.Session):
        self.session = session
        self.ec2 = session.client('ec2')
    
    def collect_all(self) -> Dict[str, Any]:
        """Collect all VPC data"""
        try:
            return {
                'vpc': {
                    'vpcs': self._collect_vpcs(),
                    'vpn_connections': self._collect_vpn_connections(),
                    'vpc_peerings': self._collect_vpc_peerings()
                }
            }
        except Exception as e:
            logger.error(f"Failed to collect VPC data: {e}")
            return {'vpc': {'error': str(e)}}
    
    def _collect_vpcs(self) -> List[Dict[str, Any]]:
        """Collect VPCs"""
        try:
            response = self.ec2.describe_vpcs()
            vpcs = []
            
            for vpc in response.get('Vpcs', []):
                vpcs.append({
                    'VpcId': vpc['VpcId'],
                    'CidrBlock': vpc['CidrBlock'],
                    'DhcpOptionsId': vpc.get('DhcpOptionsId', ''),
                    'State': vpc['State'],
                    'OwnerId': vpc['OwnerId'],
                    'InstanceTenancy': vpc['InstanceTenancy'],
                    'Ipv6CidrBlockAssociationSet': vpc.get('Ipv6CidrBlockAssociationSet', []),
                    'CidrBlockAssociationSet': vpc.get('CidrBlockAssociationSet', []),
                    'IsDefault': vpc['IsDefault'],
                    'Tags': vpc.get('Tags', [])
                })
            
            return vpcs
        except Exception as e:
            logger.error(f"Failed to collect VPCs: {e}")
            return []
    
    def _collect_vpn_connections(self) -> List[Dict[str, Any]]:
        """Collect VPN connections"""
        try:
            response = self.ec2.describe_vpn_connections()
            vpn_connections = []
            
            for vpn in response.get('VpnConnections', []):
                vpn_connections.append({
                    'VpnConnectionId': vpn['VpnConnectionId'],
                    'State': vpn['State'],
                    'Type': vpn['Type'],
                    'VpnGatewayId': vpn.get('VpnGatewayId', ''),
                    'TransitGatewayId': vpn.get('TransitGatewayId', ''),
                    'CustomerGatewayId': vpn['CustomerGatewayId'],
                    'VpnGatewayId': vpn.get('VpnGatewayId', ''),
                    'TransitGatewayId': vpn.get('TransitGatewayId', ''),
                    'CustomerGatewayId': vpn['CustomerGatewayId'],
                    'Options': vpn.get('Options', {}),
                    'Routes': vpn.get('Routes', []),
                    'Tags': vpn.get('Tags', [])
                })
            
            return vpn_connections
        except Exception as e:
            logger.error(f"Failed to collect VPN connections: {e}")
            return []
    
    def _collect_vpc_peerings(self) -> List[Dict[str, Any]]:
        """Collect VPC peerings"""
        try:
            response = self.ec2.describe_vpc_peering_connections()
            vpc_peerings = []
            
            for peering in response.get('VpcPeeringConnections', []):
                vpc_peerings.append({
                    'VpcPeeringConnectionId': peering['VpcPeeringConnectionId'],
                    'Status': peering['Status'],
                    'RequesterVpcInfo': peering['RequesterVpcInfo'],
                    'AccepterVpcInfo': peering['AccepterVpcInfo'],
                    'ExpirationTime': peering.get('ExpirationTime', ''),
                    'Tags': peering.get('Tags', [])
                })
            
            return vpc_peerings
        except Exception as e:
            logger.error(f"Failed to collect VPC peerings: {e}")
            return []


