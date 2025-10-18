"""
Cognito Collector - Collects user pool data
"""
import boto3
import logging
from typing import Dict, Any, List

logger = logging.getLogger(__name__)

class CognitoCollector:
    def __init__(self, session: boto3.Session):
        self.session = session
        self.cognito = session.client('cognito-idp')
    
    def collect_all(self) -> Dict[str, Any]:
        """Collect all Cognito data"""
        try:
            return {
                'cognito': {
                    'user_pools': self._collect_user_pools()
                }
            }
        except Exception as e:
            logger.error(f"Failed to collect Cognito data: {e}")
            return {'cognito': {'error': str(e)}}
    
    def _collect_user_pools(self) -> List[Dict[str, Any]]:
        """Collect user pools"""
        try:
            response = self.cognito.list_user_pools(MaxResults=60)
            user_pools = []
            
            for pool in response.get('UserPools', []):
                try:
                    # Get detailed user pool info
                    detail = self.cognito.describe_user_pool(UserPoolId=pool['Id'])
                    pool_detail = detail.get('UserPool', {})
                    
                    user_pools.append({
                        'Id': pool['Id'],
                        'Name': pool['Name'],
                        'CreationDate': pool['CreationDate'],
                        'LastModifiedDate': pool['LastModifiedDate'],
                        'MfaConfiguration': pool_detail.get('MfaConfiguration', 'OFF'),
                        'Policies': pool_detail.get('Policies', {}),
                        'Schema': pool_detail.get('Schema', []),
                        'AutoVerifiedAttributes': pool_detail.get('AutoVerifiedAttributes', []),
                        'AliasAttributes': pool_detail.get('AliasAttributes', []),
                        'UsernameAttributes': pool_detail.get('UsernameAttributes', []),
                        'SmsVerificationMessage': pool_detail.get('SmsVerificationMessage', ''),
                        'EmailVerificationMessage': pool_detail.get('EmailVerificationMessage', ''),
                        'EmailVerificationSubject': pool_detail.get('EmailVerificationSubject', ''),
                        'VerificationMessageTemplate': pool_detail.get('VerificationMessageTemplate', {}),
                        'SmsAuthenticationMessage': pool_detail.get('SmsAuthenticationMessage', ''),
                        'UserAttributeUpdateSettings': pool_detail.get('UserAttributeUpdateSettings', {}),
                        'DeviceConfiguration': pool_detail.get('DeviceConfiguration', {}),
                        'EmailConfiguration': pool_detail.get('EmailConfiguration', {}),
                        'SmsConfiguration': pool_detail.get('SmsConfiguration', {}),
                        'UserPoolTags': pool_detail.get('UserPoolTags', {}),
                        'AdminCreateUserConfig': pool_detail.get('AdminCreateUserConfig', {}),
                        'Schema': pool_detail.get('Schema', []),
                        'UserPoolAddOns': pool_detail.get('UserPoolAddOns', {}),
                        'UsernameConfiguration': pool_detail.get('UsernameConfiguration', {}),
                        'Arn': pool_detail.get('Arn', ''),
                        'AccountRecoverySetting': pool_detail.get('AccountRecoverySetting', {}),
                        'EstimatedNumberOfUsers': pool_detail.get('EstimatedNumberOfUsers', 0),
                        'EmailConfigurationFailure': pool_detail.get('EmailConfigurationFailure', ''),
                        'Domain': pool_detail.get('Domain', ''),
                        'CustomDomain': pool_detail.get('CustomDomain', ''),
                        'AdminCreateUserConfig': pool_detail.get('AdminCreateUserConfig', {}),
                        'UserPoolAddOns': pool_detail.get('UserPoolAddOns', {}),
                        'UsernameConfiguration': pool_detail.get('UsernameConfiguration', {}),
                        'Arn': pool_detail.get('Arn', ''),
                        'AccountRecoverySetting': pool_detail.get('AccountRecoverySetting', {}),
                        'EstimatedNumberOfUsers': pool_detail.get('EstimatedNumberOfUsers', 0),
                        'EmailConfigurationFailure': pool_detail.get('EmailConfigurationFailure', ''),
                        'Domain': pool_detail.get('Domain', ''),
                        'CustomDomain': pool_detail.get('CustomDomain', '')
                    })
                except Exception as e:
                    logger.warning(f"Failed to get user pool details for {pool['Id']}: {e}")
                    continue
            
            return user_pools
        except Exception as e:
            logger.error(f"Failed to collect user pools: {e}")
            return []


