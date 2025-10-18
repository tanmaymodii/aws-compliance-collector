"""
RBAC/Tenancy System - Role-based access control and multi-tenancy
"""
import logging
from datetime import datetime, timezone
from typing import Dict, Any, List, Optional, Set
import hashlib
import json

logger = logging.getLogger(__name__)

class RBACManager:
    def __init__(self, state_storage=None):
        self.state_storage = state_storage
        
        # Role definitions
        self.roles = {
            'admin': {
                'permissions': ['*'],  # All permissions
                'description': 'Full administrative access'
            },
            'auditor': {
                'permissions': [
                    'view_findings',
                    'view_evidence',
                    'export_data',
                    'view_dashboards',
                    'view_metrics'
                ],
                'description': 'Read-only access for auditors'
            },
            'compliance_manager': {
                'permissions': [
                    'view_findings',
                    'view_evidence',
                    'export_data',
                    'view_dashboards',
                    'view_metrics',
                    'manage_controls',
                    'view_tenants'
                ],
                'description': 'Compliance management access'
            },
            'tenant_admin': {
                'permissions': [
                    'view_findings',
                    'view_evidence',
                    'export_data',
                    'view_dashboards',
                    'view_metrics',
                    'manage_tenant_accounts',
                    'view_tenant_metrics'
                ],
                'description': 'Tenant administrative access'
            },
            'viewer': {
                'permissions': [
                    'view_findings',
                    'view_dashboards',
                    'view_metrics'
                ],
                'description': 'Basic read-only access'
            }
        }
        
        # Permission definitions
        self.permissions = {
            'view_findings': {
                'description': 'View compliance findings',
                'resources': ['findings', 'controls']
            },
            'view_evidence': {
                'description': 'View evidence and audit trails',
                'resources': ['evidence', 'audit_logs']
            },
            'export_data': {
                'description': 'Export compliance data',
                'resources': ['findings', 'evidence', 'reports']
            },
            'view_dashboards': {
                'description': 'View compliance dashboards',
                'resources': ['dashboards', 'metrics']
            },
            'view_metrics': {
                'description': 'View system metrics',
                'resources': ['metrics', 'health']
            },
            'manage_controls': {
                'description': 'Manage compliance controls',
                'resources': ['controls', 'registry']
            },
            'view_tenants': {
                'description': 'View tenant information',
                'resources': ['tenants', 'accounts']
            },
            'manage_tenant_accounts': {
                'description': 'Manage tenant AWS accounts',
                'resources': ['tenants', 'accounts', 'roles']
            },
            'view_tenant_metrics': {
                'description': 'View tenant-specific metrics',
                'resources': ['tenant_metrics', 'tenant_dashboards']
            }
        }
    
    def create_tenant(self, tenant_id: str, tenant_name: str, 
                     admin_user_id: str, allowed_accounts: List[str] = None) -> Dict[str, Any]:
        """Create a new tenant"""
        try:
            tenant_data = {
                'tenant_id': tenant_id,
                'tenant_name': tenant_name,
                'admin_user_id': admin_user_id,
                'allowed_accounts': allowed_accounts or [],
                'created_at': datetime.now(timezone.utc).isoformat(),
                'status': 'active',
                'settings': {
                    'compliance_standards': ['fedramp'],
                    'notification_channels': [],
                    'retention_days': 2555  # 7 years
                }
            }
            
            if self.state_storage:
                self.state_storage.upsert_tenant(tenant_data)
            
            # Create admin user for tenant
            self.create_user(admin_user_id, tenant_id, 'tenant_admin')
            
            logger.info(f"Created tenant {tenant_id} ({tenant_name})")
            return tenant_data
            
        except Exception as e:
            logger.error(f"Failed to create tenant {tenant_id}: {e}")
            raise
    
    def create_user(self, user_id: str, tenant_id: str, role: str, 
                   additional_permissions: List[str] = None) -> Dict[str, Any]:
        """Create a user with role and permissions"""
        try:
            if role not in self.roles:
                raise ValueError(f"Invalid role: {role}")
            
            user_data = {
                'user_id': user_id,
                'tenant_id': tenant_id,
                'role': role,
                'permissions': self.roles[role]['permissions'].copy(),
                'additional_permissions': additional_permissions or [],
                'created_at': datetime.now(timezone.utc).isoformat(),
                'last_login': None,
                'status': 'active',
                'api_keys': []
            }
            
            # Add additional permissions
            if additional_permissions:
                user_data['permissions'].extend(additional_permissions)
                user_data['permissions'] = list(set(user_data['permissions']))  # Remove duplicates
            
            if self.state_storage:
                self.state_storage.upsert_user(user_data)
            
            logger.info(f"Created user {user_id} with role {role} in tenant {tenant_id}")
            return user_data
            
        except Exception as e:
            logger.error(f"Failed to create user {user_id}: {e}")
            raise
    
    def generate_api_key(self, user_id: str, tenant_id: str, 
                        key_name: str = None) -> Dict[str, Any]:
        """Generate an API key for a user"""
        try:
            # Generate API key
            key_data = f"{user_id}:{tenant_id}:{datetime.now(timezone.utc).isoformat()}"
            api_key = hashlib.sha256(key_data.encode()).hexdigest()
            
            api_key_data = {
                'key_id': api_key[:16],  # First 16 chars as key ID
                'api_key': api_key,
                'key_name': key_name or f"Key for {user_id}",
                'created_at': datetime.now(timezone.utc).isoformat(),
                'last_used': None,
                'status': 'active'
            }
            
            # Store API key
            if self.state_storage:
                self.state_storage.upsert_api_key(user_id, tenant_id, api_key_data)
            
            logger.info(f"Generated API key for user {user_id}")
            return api_key_data
            
        except Exception as e:
            logger.error(f"Failed to generate API key for user {user_id}: {e}")
            raise
    
    def authenticate_user(self, api_key: str) -> Optional[Dict[str, Any]]:
        """Authenticate a user by API key"""
        try:
            if not self.state_storage:
                return None
            
            # Get user by API key
            user_data = self.state_storage.get_user_by_api_key(api_key)
            if not user_data:
                return None
            
            # Update last login
            user_data['last_login'] = datetime.now(timezone.utc).isoformat()
            if self.state_storage:
                self.state_storage.upsert_user(user_data)
            
            return user_data
            
        except Exception as e:
            logger.error(f"Failed to authenticate user with API key: {e}")
            return None
    
    def check_permission(self, user_data: Dict[str, Any], permission: str, 
                        resource: str = None) -> bool:
        """Check if a user has a specific permission"""
        try:
            # Admin has all permissions
            if '*' in user_data.get('permissions', []):
                return True
            
            # Check if user has the permission
            if permission in user_data.get('permissions', []):
                return True
            
            # Check resource-specific permissions
            if resource:
                resource_permission = f"{permission}:{resource}"
                if resource_permission in user_data.get('permissions', []):
                    return True
            
            return False
            
        except Exception as e:
            logger.error(f"Failed to check permission {permission} for user: {e}")
            return False
    
    def filter_resources_by_tenant(self, user_data: Dict[str, Any], 
                                 resources: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Filter resources based on tenant access"""
        try:
            tenant_id = user_data.get('tenant_id')
            user_role = user_data.get('role')
            
            # Admin can see all resources
            if user_role == 'admin':
                return resources
            
            # Filter by tenant
            filtered_resources = []
            for resource in resources:
                resource_tenant = resource.get('tenant_id')
                if resource_tenant == tenant_id:
                    filtered_resources.append(resource)
            
            return filtered_resources
            
        except Exception as e:
            logger.error(f"Failed to filter resources by tenant: {e}")
            return []
    
    def filter_accounts_by_tenant(self, user_data: Dict[str, Any], 
                                accounts: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Filter AWS accounts based on tenant access"""
        try:
            tenant_id = user_data.get('tenant_id')
            user_role = user_data.get('role')
            
            # Admin can see all accounts
            if user_role == 'admin':
                return accounts
            
            # Get tenant's allowed accounts
            if not self.state_storage:
                return accounts
            
            tenant_data = self.state_storage.get_tenant(tenant_id)
            if not tenant_data:
                return []
            
            allowed_accounts = set(tenant_data.get('allowed_accounts', []))
            
            # Filter accounts
            filtered_accounts = []
            for account in accounts:
                account_id = account.get('account_id')
                if account_id in allowed_accounts:
                    filtered_accounts.append(account)
            
            return filtered_accounts
            
        except Exception as e:
            logger.error(f"Failed to filter accounts by tenant: {e}")
            return []
    
    def get_user_permissions(self, user_id: str, tenant_id: str) -> List[str]:
        """Get all permissions for a user"""
        try:
            if not self.state_storage:
                return []
            
            user_data = self.state_storage.get_user(user_id, tenant_id)
            if not user_data:
                return []
            
            return user_data.get('permissions', [])
            
        except Exception as e:
            logger.error(f"Failed to get permissions for user {user_id}: {e}")
            return []
    
    def update_user_permissions(self, user_id: str, tenant_id: str, 
                              permissions: List[str]) -> bool:
        """Update user permissions"""
        try:
            if not self.state_storage:
                return False
            
            user_data = self.state_storage.get_user(user_id, tenant_id)
            if not user_data:
                return False
            
            user_data['permissions'] = permissions
            user_data['updated_at'] = datetime.now(timezone.utc).isoformat()
            
            self.state_storage.upsert_user(user_data)
            
            logger.info(f"Updated permissions for user {user_id}")
            return True
            
        except Exception as e:
            logger.error(f"Failed to update permissions for user {user_id}: {e}")
            return False
    
    def get_tenant_users(self, tenant_id: str) -> List[Dict[str, Any]]:
        """Get all users for a tenant"""
        try:
            if not self.state_storage:
                return []
            
            return self.state_storage.get_tenant_users(tenant_id)
            
        except Exception as e:
            logger.error(f"Failed to get users for tenant {tenant_id}: {e}")
            return []
    
    def get_tenant_metrics(self, tenant_id: str) -> Dict[str, Any]:
        """Get metrics for a specific tenant"""
        try:
            if not self.state_storage:
                return {'error': 'No state storage configured'}
            
            # Get tenant data
            tenant_data = self.state_storage.get_tenant(tenant_id)
            if not tenant_data:
                return {'error': 'Tenant not found'}
            
            # Get tenant users
            users = self.get_tenant_users(tenant_id)
            
            # Get tenant findings
            findings = self.state_storage.get_findings_by_tenant(tenant_id)
            
            # Calculate metrics
            metrics = {
                'tenant_id': tenant_id,
                'tenant_name': tenant_data.get('tenant_name'),
                'total_users': len(users),
                'active_users': len([u for u in users if u.get('status') == 'active']),
                'total_findings': len(findings),
                'findings_by_status': self._count_findings_by_status(findings),
                'findings_by_control': self._count_findings_by_control(findings),
                'last_activity': self._get_last_activity(users),
                'timestamp': datetime.now(timezone.utc).isoformat()
            }
            
            return metrics
            
        except Exception as e:
            logger.error(f"Failed to get metrics for tenant {tenant_id}: {e}")
            return {'error': str(e)}
    
    def _count_findings_by_status(self, findings: List[Dict[str, Any]]) -> Dict[str, int]:
        """Count findings by status"""
        status_counts = {}
        for finding in findings:
            status = finding.get('status', 'unknown')
            status_counts[status] = status_counts.get(status, 0) + 1
        return status_counts
    
    def _count_findings_by_control(self, findings: List[Dict[str, Any]]) -> Dict[str, int]:
        """Count findings by control ID"""
        control_counts = {}
        for finding in findings:
            control_id = finding.get('control_id', 'unknown')
            control_counts[control_id] = control_counts.get(control_id, 0) + 1
        return control_counts
    
    def _get_last_activity(self, users: List[Dict[str, Any]]) -> Optional[str]:
        """Get the most recent activity timestamp"""
        last_activities = []
        for user in users:
            last_login = user.get('last_login')
            if last_login:
                last_activities.append(last_login)
        
        if last_activities:
            return max(last_activities)
        return None
    
    def create_audit_log(self, user_id: str, tenant_id: str, action: str, 
                        resource: str, details: Dict[str, Any] = None) -> bool:
        """Create an audit log entry"""
        try:
            audit_entry = {
                'user_id': user_id,
                'tenant_id': tenant_id,
                'action': action,
                'resource': resource,
                'details': details or {},
                'timestamp': datetime.now(timezone.utc).isoformat(),
                'ip_address': details.get('ip_address') if details else None,
                'user_agent': details.get('user_agent') if details else None
            }
            
            if self.state_storage:
                self.state_storage.upsert_audit_log(audit_entry)
            
            return True
            
        except Exception as e:
            logger.error(f"Failed to create audit log: {e}")
            return False
    
    def get_audit_logs(self, tenant_id: str, user_id: str = None, 
                      start_time: str = None, end_time: str = None) -> List[Dict[str, Any]]:
        """Get audit logs for a tenant"""
        try:
            if not self.state_storage:
                return []
            
            return self.state_storage.get_audit_logs(tenant_id, user_id, start_time, end_time)
            
        except Exception as e:
            logger.error(f"Failed to get audit logs for tenant {tenant_id}: {e}")
            return []

