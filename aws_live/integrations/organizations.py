"""
Organizations Integration - Account discovery and management
"""
import boto3
import logging
from datetime import datetime, timezone
from typing import Dict, Any, List, Optional
import time

logger = logging.getLogger(__name__)

class OrganizationsIntegration:
    def __init__(self, session: boto3.Session, state_storage=None):
        self.session = session
        self.orgs = session.client('organizations')
        self.sts = session.client('sts')
        self.state_storage = state_storage
        
        # Get current account info
        self.current_account = self.sts.get_caller_identity()
        self.current_account_id = self.current_account['Account']
    
    def discover_accounts(self) -> List[Dict[str, Any]]:
        """Discover all accounts in the organization"""
        try:
            accounts = []
            
            # List all accounts
            paginator = self.orgs.get_paginator('list_accounts')
            for page in paginator.paginate():
                for account in page.get('Accounts', []):
                    accounts.append({
                        'account_id': account['Id'],
                        'account_name': account['Name'],
                        'email': account['Email'],
                        'status': account['Status'],
                        'joined_method': account['JoinedMethod'],
                        'joined_timestamp': account['JoinedTimestamp'].isoformat(),
                        'tags': account.get('Tags', [])
                    })
            
            logger.info(f"Discovered {len(accounts)} accounts in organization")
            return accounts
            
        except Exception as e:
            logger.error(f"Failed to discover accounts: {e}")
            return []
    
    def get_account_details(self, account_id: str) -> Optional[Dict[str, Any]]:
        """Get detailed information about a specific account"""
        try:
            response = self.orgs.describe_account(AccountId=account_id)
            account = response.get('Account', {})
            
            return {
                'account_id': account['Id'],
                'account_name': account['Name'],
                'email': account['Email'],
                'status': account['Status'],
                'joined_method': account['JoinedMethod'],
                'joined_timestamp': account['JoinedTimestamp'].isoformat(),
                'tags': account.get('Tags', [])
            }
            
        except Exception as e:
            logger.error(f"Failed to get account details for {account_id}: {e}")
            return None
    
    def get_organizational_units(self) -> List[Dict[str, Any]]:
        """Get all organizational units"""
        try:
            ous = []
            
            # Get root OU first
            root_response = self.orgs.list_roots()
            root_ou = root_response['Roots'][0]
            ous.append({
                'ou_id': root_ou['Id'],
                'ou_name': root_ou['Name'],
                'arn': root_ou['Arn'],
                'parent_id': None,
                'is_root': True
            })
            
            # Get child OUs
            self._get_child_ous(root_ou['Id'], ous)
            
            return ous
            
        except Exception as e:
            logger.error(f"Failed to get organizational units: {e}")
            return []
    
    def _get_child_ous(self, parent_id: str, ous: List[Dict[str, Any]]):
        """Recursively get child OUs"""
        try:
            response = self.orgs.list_organizational_units_for_parent(ParentId=parent_id)
            
            for ou in response.get('OrganizationalUnits', []):
                ous.append({
                    'ou_id': ou['Id'],
                    'ou_name': ou['Name'],
                    'arn': ou['Arn'],
                    'parent_id': parent_id,
                    'is_root': False
                })
                
                # Recursively get children
                self._get_child_ous(ou['Id'], ous)
                
        except Exception as e:
            logger.warning(f"Failed to get child OUs for {parent_id}: {e}")
    
    def get_accounts_in_ou(self, ou_id: str) -> List[Dict[str, Any]]:
        """Get all accounts in a specific OU"""
        try:
            accounts = []
            
            paginator = self.orgs.get_paginator('list_accounts_for_parent')
            for page in paginator.paginate(ParentId=ou_id):
                for account in page.get('Accounts', []):
                    accounts.append({
                        'account_id': account['Id'],
                        'account_name': account['Name'],
                        'email': account['Email'],
                        'status': account['Status'],
                        'joined_method': account['JoinedMethod'],
                        'joined_timestamp': account['JoinedTimestamp'].isoformat()
                    })
            
            return accounts
            
        except Exception as e:
            logger.error(f"Failed to get accounts in OU {ou_id}: {e}")
            return []
    
    def assume_role_in_account(self, account_id: str, role_name: str = 'AWSLiveComplianceRole') -> Optional[boto3.Session]:
        """Assume a role in another account"""
        try:
            role_arn = f"arn:aws:iam::{account_id}:role/{role_name}"
            
            sts = self.session.client('sts')
            response = sts.assume_role(
                RoleArn=role_arn,
                RoleSessionName=f'AWSLiveCompliance-{int(time.time())}',
                ExternalId=f'compliance-{account_id}'  # Add external ID for security
            )
            
            credentials = response['Credentials']
            
            return boto3.Session(
                aws_access_key_id=credentials['AccessKeyId'],
                aws_secret_access_key=credentials['SecretAccessKey'],
                aws_session_token=credentials['SessionToken']
            )
            
        except Exception as e:
            logger.error(f"Failed to assume role in account {account_id}: {e}")
            return None
    
    def check_account_permissions(self, account_id: str, role_name: str = 'AWSLiveComplianceRole') -> Dict[str, Any]:
        """Check if we can assume the compliance role in an account"""
        try:
            session = self.assume_role_in_account(account_id, role_name)
            if not session:
                return {
                    'account_id': account_id,
                    'can_assume_role': False,
                    'error': 'Failed to assume role'
                }
            
            # Test basic permissions
            sts = session.client('sts')
            caller_identity = sts.get_caller_identity()
            
            # Test a few key services
            test_results = {}
            
            try:
                iam = session.client('iam')
                iam.list_users(MaxItems=1)
                test_results['iam'] = True
            except Exception as e:
                test_results['iam'] = False
                test_results['iam_error'] = str(e)
            
            try:
                s3 = session.client('s3')
                s3.list_buckets()
                test_results['s3'] = True
            except Exception as e:
                test_results['s3'] = False
                test_results['s3_error'] = str(e)
            
            try:
                config = session.client('config')
                config.describe_configuration_recorders()
                test_results['config'] = True
            except Exception as e:
                test_results['config'] = False
                test_results['config_error'] = str(e)
            
            return {
                'account_id': account_id,
                'can_assume_role': True,
                'assumed_identity': caller_identity,
                'test_results': test_results,
                'timestamp': datetime.now(timezone.utc).isoformat()
            }
            
        except Exception as e:
            logger.error(f"Failed to check permissions for account {account_id}: {e}")
            return {
                'account_id': account_id,
                'can_assume_role': False,
                'error': str(e)
            }
    
    def register_account(self, account_id: str, account_name: str, region: str = 'us-east-1') -> bool:
        """Register an account in the database"""
        try:
            if not self.state_storage:
                logger.warning("No state storage configured, skipping account registration")
                return False
            
            # Check if account already exists
            existing = self.state_storage.get_account(account_id)
            if existing:
                logger.info(f"Account {account_id} already registered")
                return True
            
            # Register new account
            account_data = {
                'account_id': account_id,
                'account_name': account_name,
                'region': region,
                'status': 'active',
                'registered_at': datetime.now(timezone.utc).isoformat(),
                'last_checked': None,
                'permissions_ok': False
            }
            
            self.state_storage.upsert_account(account_data)
            logger.info(f"Registered account {account_id} ({account_name})")
            return True
            
        except Exception as e:
            logger.error(f"Failed to register account {account_id}: {e}")
            return False
    
    def auto_enroll_new_accounts(self) -> List[Dict[str, Any]]:
        """Auto-enroll new accounts by polling CreateAccountStatus"""
        try:
            new_accounts = []
            
            # List recent account creation requests
            response = self.orgs.list_create_account_status(
                States=['IN_PROGRESS', 'SUCCEEDED']
            )
            
            for status in response.get('CreateAccountStatuses', []):
                if status['State'] == 'SUCCEEDED':
                    account_id = status.get('AccountId')
                    account_name = status.get('AccountName', 'Unknown')
                    
                    if account_id:
                        # Check if we can access this account
                        permissions = self.check_account_permissions(account_id)
                        
                        if permissions['can_assume_role']:
                            # Register the account
                            if self.register_account(account_id, account_name):
                                new_accounts.append({
                                    'account_id': account_id,
                                    'account_name': account_name,
                                    'status': 'enrolled',
                                    'permissions': permissions
                                })
                        else:
                            new_accounts.append({
                                'account_id': account_id,
                                'account_name': account_name,
                                'status': 'failed_permissions',
                                'error': permissions.get('error', 'Unknown error')
                            })
            
            return new_accounts
            
        except Exception as e:
            logger.error(f"Failed to auto-enroll new accounts: {e}")
            return []
    
    def get_organization_summary(self) -> Dict[str, Any]:
        """Get organization summary information"""
        try:
            # Get organization info
            org_response = self.orgs.describe_organization()
            organization = org_response.get('Organization', {})
            
            # Get accounts
            accounts = self.discover_accounts()
            
            # Get OUs
            ous = self.get_organizational_units()
            
            # Count by status
            account_status_counts = {}
            for account in accounts:
                status = account['status']
                account_status_counts[status] = account_status_counts.get(status, 0) + 1
            
            return {
                'organization_id': organization.get('Id'),
                'organization_arn': organization.get('Arn'),
                'master_account_id': organization.get('MasterAccountId'),
                'master_account_email': organization.get('MasterAccountEmail'),
                'feature_set': organization.get('FeatureSet'),
                'total_accounts': len(accounts),
                'account_status_counts': account_status_counts,
                'total_ous': len(ous),
                'root_ou_id': organization.get('RootId'),
                'timestamp': datetime.now(timezone.utc).isoformat()
            }
            
        except Exception as e:
            logger.error(f"Failed to get organization summary: {e}")
            return {'error': str(e)}

