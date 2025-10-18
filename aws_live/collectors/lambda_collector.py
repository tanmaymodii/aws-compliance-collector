"""
Lambda Collector - Collects Lambda function data
"""
import boto3
import logging
from typing import Dict, Any, List

logger = logging.getLogger(__name__)

class LambdaCollector:
    def __init__(self, session: boto3.Session):
        self.session = session
        self.lambda_client = session.client('lambda')
    
    def collect_all(self) -> Dict[str, Any]:
        """Collect all Lambda data"""
        try:
            return {
                'lambda': {
                    'functions': self._collect_functions()
                }
            }
        except Exception as e:
            logger.error(f"Failed to collect Lambda data: {e}")
            return {'lambda': {'error': str(e)}}
    
    def _collect_functions(self) -> List[Dict[str, Any]]:
        """Collect Lambda functions"""
        try:
            paginator = self.lambda_client.get_paginator('list_functions')
            functions = []
            
            for page in paginator.paginate():
                for function in page.get('Functions', []):
                    try:
                        # Get detailed function info
                        function_detail = self.lambda_client.get_function(FunctionName=function['FunctionName'])
                        configuration = function_detail.get('Configuration', {})
                        
                        functions.append({
                            'FunctionName': function['FunctionName'],
                            'FunctionArn': function['FunctionArn'],
                            'Runtime': function['Runtime'],
                            'Role': function['Role'],
                            'Handler': function['Handler'],
                            'CodeSize': function['CodeSize'],
                            'Description': function.get('Description', ''),
                            'Timeout': function.get('Timeout', 0),
                            'MemorySize': function.get('MemorySize', 0),
                            'LastModified': function['LastModified'],
                            'CodeSha256': function['CodeSha256'],
                            'Version': function['Version'],
                            'VpcConfig': function.get('VpcConfig', {}),
                            'DeadLetterConfig': function.get('DeadLetterConfig', {}),
                            'Environment': function.get('Environment', {}),
                            'KMSKeyArn': function.get('KMSKeyArn', ''),
                            'TracingConfig': function.get('TracingConfig', {}),
                            'MasterArn': function.get('MasterArn', ''),
                            'RevisionId': function.get('RevisionId', ''),
                            'Layers': function.get('Layers', []),
                            'State': function.get('State', ''),
                            'StateReason': function.get('StateReason', ''),
                            'StateReasonCode': function.get('StateReasonCode', ''),
                            'LastUpdateStatus': function.get('LastUpdateStatus', ''),
                            'LastUpdateStatusReason': function.get('LastUpdateStatusReason', ''),
                            'LastUpdateStatusReasonCode': function.get('LastUpdateStatusReasonCode', ''),
                            'PackageType': function.get('PackageType', ''),
                            'Architectures': function.get('Architectures', []),
                            'EphemeralStorage': function.get('EphemeralStorage', {}),
                            'SnapStart': function.get('SnapStart', {}),
                            'RuntimeManagementConfig': function.get('RuntimeManagementConfig', {}),
                            'Tags': function.get('Tags', {})
                        })
                    except Exception as e:
                        logger.warning(f"Failed to get function details for {function['FunctionName']}: {e}")
                        continue
            
            return functions
        except Exception as e:
            logger.error(f"Failed to collect functions: {e}")
            return []
