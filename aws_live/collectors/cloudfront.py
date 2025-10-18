"""
CloudFront Collector - Collects distribution data
"""
import boto3
import logging
from typing import Dict, Any, List

logger = logging.getLogger(__name__)

class CloudFrontCollector:
    def __init__(self, session: boto3.Session):
        self.session = session
        self.cloudfront = session.client('cloudfront')
    
    def collect_all(self) -> Dict[str, Any]:
        """Collect all CloudFront data"""
        try:
            return {
                'cloudfront': {
                    'distributions': self._collect_distributions()
                }
            }
        except Exception as e:
            logger.error(f"Failed to collect CloudFront data: {e}")
            return {'cloudfront': {'error': str(e)}}
    
    def _collect_distributions(self) -> List[Dict[str, Any]]:
        """Collect distributions"""
        try:
            response = self.cloudfront.list_distributions()
            distributions = []
            
            for dist in response.get('DistributionList', {}).get('Items', []):
                try:
                    # Get detailed distribution info
                    detail = self.cloudfront.get_distribution(Id=dist['Id'])
                    dist_detail = detail.get('Distribution', {})
                    config = dist_detail.get('DistributionConfig', {})
                    
                    distributions.append({
                        'Id': dist['Id'],
                        'ARN': dist['ARN'],
                        'Status': dist['Status'],
                        'DomainName': dist['DomainName'],
                        'Enabled': config.get('Enabled', False),
                        'PriceClass': config.get('PriceClass', ''),
                        'ViewerProtocolPolicy': config.get('DefaultCacheBehavior', {}).get('ViewerProtocolPolicy', ''),
                        'SslSupportMethod': config.get('DefaultCacheBehavior', {}).get('ViewerCertificate', {}).get('SslSupportMethod', ''),
                        'MinimumProtocolVersion': config.get('DefaultCacheBehavior', {}).get('ViewerCertificate', {}).get('MinimumProtocolVersion', ''),
                        'HttpVersion': config.get('HttpVersion', ''),
                        'IsIPV6Enabled': config.get('IsIPV6Enabled', False),
                        'CreatedTime': dist.get('CreatedTime', ''),
                        'LastModifiedTime': dist.get('LastModifiedTime', '')
                    })
                except Exception as e:
                    logger.warning(f"Failed to get distribution details for {dist['Id']}: {e}")
                    continue
            
            return distributions
        except Exception as e:
            logger.error(f"Failed to collect distributions: {e}")
            return []


