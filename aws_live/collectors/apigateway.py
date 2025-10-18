"""
API Gateway Collector - Collects REST API data
"""
import boto3
import logging
from typing import Dict, Any, List

logger = logging.getLogger(__name__)

class APIGatewayCollector:
    def __init__(self, session: boto3.Session):
        self.session = session
        self.apigateway = session.client('apigateway')
    
    def collect_all(self) -> Dict[str, Any]:
        """Collect all API Gateway data"""
        try:
            return {
                'apigateway': {
                    'rest_apis': self._collect_rest_apis()
                }
            }
        except Exception as e:
            logger.error(f"Failed to collect API Gateway data: {e}")
            return {'apigateway': {'error': str(e)}}
    
    def _collect_rest_apis(self) -> List[Dict[str, Any]]:
        """Collect REST APIs"""
        try:
            response = self.apigateway.get_rest_apis()
            rest_apis = []
            
            for api in response.get('items', []):
                try:
                    # Get detailed API info
                    stages = self.apigateway.get_stages(restApiId=api['id'])
                    
                    rest_apis.append({
                        'id': api['id'],
                        'name': api['name'],
                        'description': api.get('description', ''),
                        'createdDate': api.get('createdDate', ''),
                        'version': api.get('version', ''),
                        'warnings': api.get('warnings', []),
                        'binaryMediaTypes': api.get('binaryMediaTypes', []),
                        'minimumCompressionSize': api.get('minimumCompressionSize', ''),
                        'apiKeySource': api.get('apiKeySource', ''),
                        'endpointConfiguration': api.get('endpointConfiguration', {}),
                        'policy': api.get('policy', ''),
                        'tags': api.get('tags', {}),
                        'stages': stages.get('item', [])
                    })
                except Exception as e:
                    logger.warning(f"Failed to get API details for {api['id']}: {e}")
                    continue
            
            return rest_apis
        except Exception as e:
            logger.error(f"Failed to collect REST APIs: {e}")
            return []


