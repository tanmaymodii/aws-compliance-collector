"""
S3 Collector - Gathers S3-related evidence for compliance checks
"""
import boto3
import json
from datetime import datetime
from typing import Dict, Any, Optional
import logging

logger = logging.getLogger(__name__)

class S3Collector:
    def __init__(self, session: boto3.Session):
        self.s3 = session.client('s3')
        self.s3_control = session.client('s3control')
        self.config = session.client('config')
        
    def collect_buckets(self) -> Dict[str, Any]:
        """Collect S3 bucket information including encryption and public access settings"""
        try:
            buckets = []
            response = self.s3.list_buckets()
            
            for bucket in response.get('Buckets', []):
                bucket_name = bucket['Name']
                bucket_data = {
                    "Name": bucket_name,
                    "CreationDate": bucket['CreationDate'].isoformat(),
                    "Region": None,
                    "DefaultEncryption": None,
                    "PublicAccessBlock": None,
                    "Versioning": None,
                    "Logging": None,
                    "Policy": None,
                    "ACL": None
                }
                
                try:
                    # Get bucket location
                    location_response = self.s3.get_bucket_location(Bucket=bucket_name)
                    bucket_data["Region"] = location_response.get('LocationConstraint', 'us-east-1')
                except Exception as e:
                    logger.warning(f"Failed to get location for bucket {bucket_name}: {e}")
                
                try:
                    # Get default encryption
                    encryption_response = self.s3.get_bucket_encryption(Bucket=bucket_name)
                    bucket_data["DefaultEncryption"] = encryption_response.get('ServerSideEncryptionConfiguration', {})
                except Exception as e:
                    logger.warning(f"Failed to get encryption for bucket {bucket_name}: {e}")
                    bucket_data["DefaultEncryption"] = {"Rules": []}
                
                try:
                    # Get public access block
                    pab_response = self.s3.get_public_access_block(Bucket=bucket_name)
                    bucket_data["PublicAccessBlock"] = pab_response.get('PublicAccessBlockConfiguration', {})
                except Exception as e:
                    logger.warning(f"Failed to get public access block for bucket {bucket_name}: {e}")
                    bucket_data["PublicAccessBlock"] = {
                        "BlockPublicAcls": False,
                        "IgnorePublicAcls": False,
                        "BlockPublicPolicy": False,
                        "RestrictPublicBuckets": False
                    }
                
                try:
                    # Get versioning
                    versioning_response = self.s3.get_bucket_versioning(Bucket=bucket_name)
                    bucket_data["Versioning"] = versioning_response
                except Exception as e:
                    logger.warning(f"Failed to get versioning for bucket {bucket_name}: {e}")
                    bucket_data["Versioning"] = {"Status": "Suspended"}
                
                try:
                    # Get logging
                    logging_response = self.s3.get_bucket_logging(Bucket=bucket_name)
                    bucket_data["Logging"] = logging_response.get('LoggingEnabled', None)
                except Exception as e:
                    logger.warning(f"Failed to get logging for bucket {bucket_name}: {e}")
                    bucket_data["Logging"] = None
                
                try:
                    # Get bucket policy
                    policy_response = self.s3.get_bucket_policy(Bucket=bucket_name)
                    bucket_data["Policy"] = json.loads(policy_response.get('Policy', '{}'))
                except Exception as e:
                    logger.warning(f"Failed to get policy for bucket {bucket_name}: {e}")
                    bucket_data["Policy"] = {}
                
                try:
                    # Get bucket ACL
                    acl_response = self.s3.get_bucket_acl(Bucket=bucket_name)
                    bucket_data["ACL"] = acl_response
                except Exception as e:
                    logger.warning(f"Failed to get ACL for bucket {bucket_name}: {e}")
                    bucket_data["ACL"] = {"Grants": []}
                
                buckets.append(bucket_data)
            
            return {
                "buckets": buckets,
                "timestamp": datetime.utcnow().isoformat(),
                "region": self.s3.meta.region_name
            }
        except Exception as e:
            logger.error(f"Failed to collect S3 buckets: {e}")
            return {"error": str(e), "timestamp": datetime.utcnow().isoformat()}
    
    def collect_all(self) -> Dict[str, Any]:
        """Collect all S3 evidence"""
        return {
            "s3": self.collect_buckets()
        }

