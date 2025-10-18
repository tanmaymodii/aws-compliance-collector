"""
IAM Collector - Gathers IAM-related evidence for compliance checks
"""
import boto3
import json
from datetime import datetime
from typing import Dict, Any, Optional
import logging

logger = logging.getLogger(__name__)

class IAMCollector:
    def __init__(self, session: boto3.Session):
        self.iam = session.client('iam')
        self.config = session.client('config')
        
    def collect_account_summary(self) -> Dict[str, Any]:
        """Collect IAM account summary information"""
        try:
            response = self.iam.get_account_summary()
            return {
                "account_summary": response.get('Summary', {}),
                "timestamp": datetime.utcnow().isoformat(),
                "region": self.iam.meta.region_name
            }
        except Exception as e:
            logger.error(f"Failed to collect IAM account summary: {e}")
            return {"error": str(e), "timestamp": datetime.utcnow().isoformat()}
    
    def collect_password_policy(self) -> Dict[str, Any]:
        """Collect IAM password policy"""
        try:
            response = self.iam.get_account_password_policy()
            return {
                "password_policy": response.get('PasswordPolicy', {}),
                "timestamp": datetime.utcnow().isoformat(),
                "region": self.iam.meta.region_name
            }
        except Exception as e:
            logger.error(f"Failed to collect IAM password policy: {e}")
            return {"error": str(e), "timestamp": datetime.utcnow().isoformat()}
    
    def collect_users(self) -> Dict[str, Any]:
        """Collect IAM users with MFA and access key information"""
        try:
            users = []
            paginator = self.iam.get_paginator('list_users')
            
            for page in paginator.paginate():
                for user in page['Users']:
                    user_data = {
                        "UserName": user['UserName'],
                        "UserId": user['UserId'],
                        "Arn": user['Arn'],
                        "CreateDate": user['CreateDate'].isoformat(),
                        "Path": user['Path']
                    }
                    
                    # Get MFA devices
                    try:
                        mfa_response = self.iam.list_mfa_devices(UserName=user['UserName'])
                        user_data["MfaDevices"] = mfa_response.get('MFADevices', [])
                    except Exception as e:
                        logger.warning(f"Failed to get MFA devices for user {user['UserName']}: {e}")
                        user_data["MfaDevices"] = []
                    
                    # Get access keys
                    try:
                        keys_response = self.iam.list_access_keys(UserName=user['UserName'])
                        access_keys = []
                        for key in keys_response.get('AccessKeyMetadata', []):
                            key_data = {
                                "AccessKeyId": key['AccessKeyId'],
                                "Status": key['Status'],
                                "CreateDate": key['CreateDate'].isoformat()
                            }
                            # Get last used information
                            try:
                                last_used = self.iam.get_access_key_last_used(AccessKeyId=key['AccessKeyId'])
                                if 'LastUsedDate' in last_used.get('AccessKeyLastUsed', {}):
                                    key_data["LastUsedDate"] = last_used['AccessKeyLastUsed']['LastUsedDate'].isoformat()
                                else:
                                    key_data["LastUsedDate"] = None
                            except Exception:
                                key_data["LastUsedDate"] = None
                            access_keys.append(key_data)
                        user_data["AccessKeys"] = access_keys
                    except Exception as e:
                        logger.warning(f"Failed to get access keys for user {user['UserName']}: {e}")
                        user_data["AccessKeys"] = []
                    
                    # Get credential report data if available
                    try:
                        # This would require generating a credential report first
                        user_data["CredentialsLastUsed"] = None
                    except Exception:
                        user_data["CredentialsLastUsed"] = None
                    
                    users.append(user_data)
            
            return {
                "users": users,
                "timestamp": datetime.utcnow().isoformat(),
                "region": self.iam.meta.region_name
            }
        except Exception as e:
            logger.error(f"Failed to collect IAM users: {e}")
            return {"error": str(e), "timestamp": datetime.utcnow().isoformat()}
    
    def collect_policies(self) -> Dict[str, Any]:
        """Collect IAM policies"""
        try:
            policies = []
            
            # Customer managed policies
            paginator = self.iam.get_paginator('list_policies')
            for page in paginator.paginate(Scope='Local'):
                for policy in page['Policies']:
                    try:
                        policy_version = self.iam.get_policy_version(
                            PolicyArn=policy['Arn'],
                            VersionId=policy['DefaultVersionId']
                        )
                        policy_data = {
                            "PolicyName": policy['PolicyName'],
                            "PolicyId": policy['PolicyId'],
                            "Arn": policy['Arn'],
                            "Path": policy['Path'],
                            "DefaultVersionId": policy['DefaultVersionId'],
                            "CreateDate": policy['CreateDate'].isoformat(),
                            "UpdateDate": policy['UpdateDate'].isoformat(),
                            "PolicyDocument": policy_version['PolicyVersion']['Document']
                        }
                        policies.append(policy_data)
                    except Exception as e:
                        logger.warning(f"Failed to get policy document for {policy['Arn']}: {e}")
                        policies.append({
                            "PolicyName": policy['PolicyName'],
                            "Arn": policy['Arn'],
                            "error": str(e)
                        })
            
            return {
                "policies": policies,
                "timestamp": datetime.utcnow().isoformat(),
                "region": self.iam.meta.region_name
            }
        except Exception as e:
            logger.error(f"Failed to collect IAM policies: {e}")
            return {"error": str(e), "timestamp": datetime.utcnow().isoformat()}
    
    def collect_account_aliases(self) -> Dict[str, Any]:
        """Collect IAM account aliases"""
        try:
            response = self.iam.list_account_aliases()
            return {
                "account_aliases": response.get('AccountAliases', []),
                "timestamp": datetime.utcnow().isoformat(),
                "region": self.iam.meta.region_name
            }
        except Exception as e:
            logger.error(f"Failed to collect IAM account aliases: {e}")
            return {"error": str(e), "timestamp": datetime.utcnow().isoformat()}
    
    def collect_all(self) -> Dict[str, Any]:
        """Collect all IAM evidence"""
        return {
            "iam": {
                **self.collect_account_summary(),
                **self.collect_password_policy(),
                **self.collect_users(),
                **self.collect_policies(),
                **self.collect_account_aliases()
            }
        }

