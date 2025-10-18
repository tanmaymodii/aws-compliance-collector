"""
ELBv2 Collector - Collects load balancer data
"""
import boto3
import logging
from typing import Dict, Any, List

logger = logging.getLogger(__name__)

class ELBv2Collector:
    def __init__(self, session: boto3.Session):
        self.session = session
        self.elbv2 = session.client('elbv2')
    
    def collect_all(self) -> Dict[str, Any]:
        """Collect all ELBv2 data"""
        try:
            return {
                'elbv2': {
                    'load_balancers': self._collect_load_balancers(),
                    'listeners': self._collect_listeners()
                }
            }
        except Exception as e:
            logger.error(f"Failed to collect ELBv2 data: {e}")
            return {'elbv2': {'error': str(e)}}
    
    def _collect_load_balancers(self) -> List[Dict[str, Any]]:
        """Collect load balancers"""
        try:
            response = self.elbv2.describe_load_balancers()
            load_balancers = []
            
            for lb in response.get('LoadBalancers', []):
                try:
                    # Get detailed load balancer info
                    attributes = self.elbv2.describe_load_balancer_attributes(LoadBalancerArn=lb['LoadBalancerArn'])
                    
                    load_balancers.append({
                        'LoadBalancerArn': lb['LoadBalancerArn'],
                        'DNSName': lb['DNSName'],
                        'CanonicalHostedZoneId': lb['CanonicalHostedZoneId'],
                        'CreatedTime': lb['CreatedTime'],
                        'LoadBalancerName': lb['LoadBalancerName'],
                        'Scheme': lb['Scheme'],
                        'State': lb['State'],
                        'Type': lb['Type'],
                        'VpcId': lb['VpcId'],
                        'AvailabilityZones': lb['AvailabilityZones'],
                        'SecurityGroups': lb['SecurityGroups'],
                        'IpAddressType': lb['IpAddressType'],
                        'Attributes': {attr['Key']: attr['Value'] for attr in attributes.get('Attributes', [])}
                    })
                except Exception as e:
                    logger.warning(f"Failed to get load balancer details for {lb['LoadBalancerArn']}: {e}")
                    continue
            
            return load_balancers
        except Exception as e:
            logger.error(f"Failed to collect load balancers: {e}")
            return []
    
    def _collect_listeners(self) -> List[Dict[str, Any]]:
        """Collect listeners"""
        try:
            response = self.elbv2.describe_listeners()
            listeners = []
            
            for listener in response.get('Listeners', []):
                listeners.append({
                    'ListenerArn': listener['ListenerArn'],
                    'LoadBalancerArn': listener['LoadBalancerArn'],
                    'Port': listener['Port'],
                    'Protocol': listener['Protocol'],
                    'SslPolicy': listener.get('SslPolicy', ''),
                    'Certificates': listener.get('Certificates', []),
                    'DefaultActions': listener.get('DefaultActions', [])
                })
            
            return listeners
        except Exception as e:
            logger.error(f"Failed to collect listeners: {e}")
            return []


