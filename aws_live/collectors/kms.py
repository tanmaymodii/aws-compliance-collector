"""
KMS Collector - Gathers KMS-related evidence for compliance checks
"""
import boto3
import json
from datetime import datetime
from typing import Dict, Any, Optional
import logging

logger = logging.getLogger(__name__)

class KMSCollector:
    def __init__(self, session: boto3.Session):
        self.kms = session.client('kms')
        self.config = session.client('config')
        
    def collect_keys(self) -> Dict[str, Any]:
        """Collect KMS keys with rotation and policy information"""
        try:
            keys = []
            paginator = self.kms.get_paginator('list_keys')
            
            for page in paginator.paginate():
                for key in page.get('Keys', []):
                    key_id = key['KeyId']
                    key_data = {
                        "KeyId": key_id,
                        "Arn": key['KeyArn']
                    }
                    
                    try:
                        # Get key metadata
                        metadata_response = self.kms.describe_key(KeyId=key_id)
                        key_metadata = metadata_response['KeyMetadata']
                        key_data.update({
                            "AWSAccountId": key_metadata['AWSAccountId'],
                            "KeyId": key_metadata['KeyId'],
                            "Arn": key_metadata['Arn'],
                            "CreationDate": key_metadata['CreationDate'].isoformat(),
                            "Enabled": key_metadata['Enabled'],
                            "Description": key_metadata.get('Description', ''),
                            "KeyUsage": key_metadata['KeyUsage'],
                            "KeyState": key_metadata['KeyState'],
                            "Origin": key_metadata['Origin'],
                            "KeyManager": key_metadata['KeyManager'],
                            "CustomerMasterKeySpec": key_metadata.get('CustomerMasterKeySpec'),
                            "KeySpec": key_metadata.get('KeySpec'),
                            "EncryptionAlgorithms": key_metadata.get('EncryptionAlgorithms', []),
                            "SigningAlgorithms": key_metadata.get('SigningAlgorithms', [])
                        })
                        
                        # Get key rotation status
                        try:
                            rotation_response = self.kms.get_key_rotation_status(KeyId=key_id)
                            key_data["KeyRotationEnabled"] = rotation_response.get('KeyRotationEnabled', False)
                        except Exception as e:
                            logger.warning(f"Failed to get rotation status for key {key_id}: {e}")
                            key_data["KeyRotationEnabled"] = False
                        
                        # Get key policy
                        try:
                            policy_response = self.kms.get_key_policy(KeyId=key_id, PolicyName='default')
                            key_data["KeyPolicy"] = json.loads(policy_response.get('Policy', '{}'))
                        except Exception as e:
                            logger.warning(f"Failed to get policy for key {key_id}: {e}")
                            key_data["KeyPolicy"] = {}
                        
                        # Determine if customer managed
                        key_data["CustomerManaged"] = key_metadata['KeyManager'] == 'CUSTOMER'
                        
                    except Exception as e:
                        logger.warning(f"Failed to get metadata for key {key_id}: {e}")
                        key_data["error"] = str(e)
                    
                    keys.append(key_data)
            
            return {
                "keys": keys,
                "timestamp": datetime.utcnow().isoformat(),
                "region": self.kms.meta.region_name
            }
        except Exception as e:
            logger.error(f"Failed to collect KMS keys: {e}")
            return {"error": str(e), "timestamp": datetime.utcnow().isoformat()}
    
    def collect_all(self) -> Dict[str, Any]:
        """Collect all KMS evidence"""
        return {
            "kms": self.collect_keys()
        }

