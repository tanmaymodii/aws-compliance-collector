"""
Region Matrix Tracker - Track service coverage across accounts and regions
"""
import boto3
import logging
from datetime import datetime, timezone
from typing import Dict, Any, List, Optional, Set

logger = logging.getLogger(__name__)

class RegionMatrixTracker:
    def __init__(self, session: boto3.Session, state_storage=None):
        self.session = session
        self.state_storage = state_storage
        
        # Define services to track
        self.tracked_services = [
            'config',
            'securityhub',
            'guardduty',
            'inspector',
            'cloudtrail',
            'cloudwatch',
            's3',
            'iam',
            'kms',
            'ec2',
            'rds',
            'elbv2',
            'apigateway',
            'cloudfront',
            'route53',
            'wafv2'
        ]
        
        # Get all available regions
        self.available_regions = self._get_available_regions()
    
    def _get_available_regions(self) -> List[str]:
        """Get all available AWS regions"""
        try:
            regions = self.session.get_available_regions('ec2')
            return sorted(regions)
        except Exception as e:
            logger.error(f"Failed to get available regions: {e}")
            return []
    
    def check_service_coverage(self, account_id: str, region: str, service: str) -> Dict[str, Any]:
        """Check if a service is available/enabled in a specific account/region"""
        try:
            # Create session for the specific account/region
            session = boto3.Session(region_name=region)
            
            coverage_info = {
                'account_id': account_id,
                'region': region,
                'service': service,
                'available': False,
                'enabled': False,
                'error': None,
                'timestamp': datetime.now(timezone.utc).isoformat()
            }
            
            # Check service-specific availability
            if service == 'config':
                coverage_info.update(self._check_config_coverage(session))
            elif service == 'securityhub':
                coverage_info.update(self._check_securityhub_coverage(session))
            elif service == 'guardduty':
                coverage_info.update(self._check_guardduty_coverage(session))
            elif service == 'inspector':
                coverage_info.update(self._check_inspector_coverage(session))
            elif service == 'cloudtrail':
                coverage_info.update(self._check_cloudtrail_coverage(session))
            elif service == 'cloudwatch':
                coverage_info.update(self._check_cloudwatch_coverage(session))
            elif service == 's3':
                coverage_info.update(self._check_s3_coverage(session))
            elif service == 'iam':
                coverage_info.update(self._check_iam_coverage(session))
            elif service == 'kms':
                coverage_info.update(self._check_kms_coverage(session))
            elif service == 'ec2':
                coverage_info.update(self._check_ec2_coverage(session))
            elif service == 'rds':
                coverage_info.update(self._check_rds_coverage(session))
            elif service == 'elbv2':
                coverage_info.update(self._check_elbv2_coverage(session))
            elif service == 'apigateway':
                coverage_info.update(self._check_apigateway_coverage(session))
            elif service == 'cloudfront':
                coverage_info.update(self._check_cloudfront_coverage(session))
            elif service == 'route53':
                coverage_info.update(self._check_route53_coverage(session))
            elif service == 'wafv2':
                coverage_info.update(self._check_wafv2_coverage(session))
            else:
                coverage_info['error'] = f'Unknown service: {service}'
            
            return coverage_info
            
        except Exception as e:
            logger.error(f"Failed to check {service} coverage in {account_id}/{region}: {e}")
            return {
                'account_id': account_id,
                'region': region,
                'service': service,
                'available': False,
                'enabled': False,
                'error': str(e),
                'timestamp': datetime.now(timezone.utc).isoformat()
            }
    
    def _check_config_coverage(self, session: boto3.Session) -> Dict[str, Any]:
        """Check Config service coverage"""
        try:
            config = session.client('config')
            config.describe_configuration_recorders()
            return {'available': True, 'enabled': True}
        except config.exceptions.NoAvailableConfigurationRecorderException:
            return {'available': True, 'enabled': False}
        except Exception as e:
            return {'available': False, 'enabled': False, 'error': str(e)}
    
    def _check_securityhub_coverage(self, session: boto3.Session) -> Dict[str, Any]:
        """Check Security Hub coverage"""
        try:
            securityhub = session.client('securityhub')
            response = securityhub.describe_hub()
            return {'available': True, 'enabled': True, 'hub_arn': response.get('HubArn')}
        except securityhub.exceptions.InvalidAccessException:
            return {'available': True, 'enabled': False}
        except Exception as e:
            return {'available': False, 'enabled': False, 'error': str(e)}
    
    def _check_guardduty_coverage(self, session: boto3.Session) -> Dict[str, Any]:
        """Check GuardDuty coverage"""
        try:
            guardduty = session.client('guardduty')
            response = guardduty.list_detectors()
            detectors = response.get('DetectorIds', [])
            return {'available': True, 'enabled': len(detectors) > 0, 'detector_count': len(detectors)}
        except Exception as e:
            return {'available': False, 'enabled': False, 'error': str(e)}
    
    def _check_inspector_coverage(self, session: boto3.Session) -> Dict[str, Any]:
        """Check Inspector coverage"""
        try:
            inspector = session.client('inspector')
            response = inspector.list_assessment_targets()
            targets = response.get('assessmentTargetArns', [])
            return {'available': True, 'enabled': len(targets) > 0, 'target_count': len(targets)}
        except Exception as e:
            return {'available': False, 'enabled': False, 'error': str(e)}
    
    def _check_cloudtrail_coverage(self, session: boto3.Session) -> Dict[str, Any]:
        """Check CloudTrail coverage"""
        try:
            cloudtrail = session.client('cloudtrail')
            response = cloudtrail.describe_trails()
            trails = response.get('trailList', [])
            return {'available': True, 'enabled': len(trails) > 0, 'trail_count': len(trails)}
        except Exception as e:
            return {'available': False, 'enabled': False, 'error': str(e)}
    
    def _check_cloudwatch_coverage(self, session: boto3.Session) -> Dict[str, Any]:
        """Check CloudWatch coverage"""
        try:
            logs = session.client('logs')
            logs.describe_log_groups()
            return {'available': True, 'enabled': True}
        except Exception as e:
            return {'available': False, 'enabled': False, 'error': str(e)}
    
    def _check_s3_coverage(self, session: boto3.Session) -> Dict[str, Any]:
        """Check S3 coverage"""
        try:
            s3 = session.client('s3')
            response = s3.list_buckets()
            buckets = response.get('Buckets', [])
            return {'available': True, 'enabled': True, 'bucket_count': len(buckets)}
        except Exception as e:
            return {'available': False, 'enabled': False, 'error': str(e)}
    
    def _check_iam_coverage(self, session: boto3.Session) -> Dict[str, Any]:
        """Check IAM coverage"""
        try:
            iam = session.client('iam')
            iam.list_users(MaxItems=1)
            return {'available': True, 'enabled': True}
        except Exception as e:
            return {'available': False, 'enabled': False, 'error': str(e)}
    
    def _check_kms_coverage(self, session: boto3.Session) -> Dict[str, Any]:
        """Check KMS coverage"""
        try:
            kms = session.client('kms')
            response = kms.list_keys()
            keys = response.get('Keys', [])
            return {'available': True, 'enabled': True, 'key_count': len(keys)}
        except Exception as e:
            return {'available': False, 'enabled': False, 'error': str(e)}
    
    def _check_ec2_coverage(self, session: boto3.Session) -> Dict[str, Any]:
        """Check EC2 coverage"""
        try:
            ec2 = session.client('ec2')
            response = ec2.describe_instances()
            instances = response.get('Reservations', [])
            return {'available': True, 'enabled': True, 'instance_count': len(instances)}
        except Exception as e:
            return {'available': False, 'enabled': False, 'error': str(e)}
    
    def _check_rds_coverage(self, session: boto3.Session) -> Dict[str, Any]:
        """Check RDS coverage"""
        try:
            rds = session.client('rds')
            response = rds.describe_db_instances()
            instances = response.get('DBInstances', [])
            return {'available': True, 'enabled': True, 'instance_count': len(instances)}
        except Exception as e:
            return {'available': False, 'enabled': False, 'error': str(e)}
    
    def _check_elbv2_coverage(self, session: boto3.Session) -> Dict[str, Any]:
        """Check ELBv2 coverage"""
        try:
            elbv2 = session.client('elbv2')
            response = elbv2.describe_load_balancers()
            lbs = response.get('LoadBalancers', [])
            return {'available': True, 'enabled': True, 'lb_count': len(lbs)}
        except Exception as e:
            return {'available': False, 'enabled': False, 'error': str(e)}
    
    def _check_apigateway_coverage(self, session: boto3.Session) -> Dict[str, Any]:
        """Check API Gateway coverage"""
        try:
            apigateway = session.client('apigateway')
            response = apigateway.get_rest_apis()
            apis = response.get('items', [])
            return {'available': True, 'enabled': True, 'api_count': len(apis)}
        except Exception as e:
            return {'available': False, 'enabled': False, 'error': str(e)}
    
    def _check_cloudfront_coverage(self, session: boto3.Session) -> Dict[str, Any]:
        """Check CloudFront coverage"""
        try:
            cloudfront = session.client('cloudfront')
            response = cloudfront.list_distributions()
            distributions = response.get('DistributionList', {}).get('Items', [])
            return {'available': True, 'enabled': True, 'distribution_count': len(distributions)}
        except Exception as e:
            return {'available': False, 'enabled': False, 'error': str(e)}
    
    def _check_route53_coverage(self, session: boto3.Session) -> Dict[str, Any]:
        """Check Route53 coverage"""
        try:
            route53 = session.client('route53')
            response = route53.list_hosted_zones()
            zones = response.get('HostedZones', [])
            return {'available': True, 'enabled': True, 'zone_count': len(zones)}
        except Exception as e:
            return {'available': False, 'enabled': False, 'error': str(e)}
    
    def _check_wafv2_coverage(self, session: boto3.Session) -> Dict[str, Any]:
        """Check WAFv2 coverage"""
        try:
            wafv2 = session.client('wafv2')
            response = wafv2.list_web_acls(Scope='REGIONAL')
            web_acls = response.get('WebACLs', [])
            return {'available': True, 'enabled': True, 'web_acl_count': len(web_acls)}
        except Exception as e:
            return {'available': False, 'enabled': False, 'error': str(e)}
    
    def build_region_matrix(self, account_ids: List[str]) -> Dict[str, Any]:
        """Build the complete region matrix for all accounts"""
        try:
            matrix = {
                'accounts': {},
                'regions': self.available_regions,
                'services': self.tracked_services,
                'summary': {
                    'total_accounts': len(account_ids),
                    'total_regions': len(self.available_regions),
                    'total_services': len(self.tracked_services),
                    'total_combinations': len(account_ids) * len(self.available_regions) * len(self.tracked_services)
                },
                'timestamp': datetime.now(timezone.utc).isoformat()
            }
            
            for account_id in account_ids:
                matrix['accounts'][account_id] = {
                    'regions': {},
                    'summary': {
                        'total_regions': 0,
                        'enabled_regions': 0,
                        'total_services': 0,
                        'enabled_services': 0
                    }
                }
                
                for region in self.available_regions:
                    matrix['accounts'][account_id]['regions'][region] = {
                        'services': {},
                        'summary': {
                            'total_services': 0,
                            'enabled_services': 0,
                            'available_services': 0
                        }
                    }
                    
                    for service in self.tracked_services:
                        coverage = self.check_service_coverage(account_id, region, service)
                        matrix['accounts'][account_id]['regions'][region]['services'][service] = coverage
                        
                        # Update summaries
                        if coverage['available']:
                            matrix['accounts'][account_id]['regions'][region]['summary']['available_services'] += 1
                        if coverage['enabled']:
                            matrix['accounts'][account_id]['regions'][region]['summary']['enabled_services'] += 1
                        matrix['accounts'][account_id]['regions'][region]['summary']['total_services'] += 1
                    
                    # Update account summary
                    matrix['accounts'][account_id]['summary']['total_regions'] += 1
                    if matrix['accounts'][account_id]['regions'][region]['summary']['enabled_services'] > 0:
                        matrix['accounts'][account_id]['summary']['enabled_regions'] += 1
                    matrix['accounts'][account_id]['summary']['total_services'] += matrix['accounts'][account_id]['regions'][region]['summary']['total_services']
                    matrix['accounts'][account_id]['summary']['enabled_services'] += matrix['accounts'][account_id]['regions'][region]['summary']['enabled_services']
            
            return matrix
            
        except Exception as e:
            logger.error(f"Failed to build region matrix: {e}")
            return {'error': str(e)}
    
    def get_dark_regions(self, account_id: str) -> List[Dict[str, Any]]:
        """Get regions with no enabled services for an account"""
        try:
            dark_regions = []
            
            for region in self.available_regions:
                region_services = []
                for service in self.tracked_services:
                    coverage = self.check_service_coverage(account_id, region, service)
                    region_services.append(coverage)
                
                enabled_count = sum(1 for s in region_services if s['enabled'])
                if enabled_count == 0:
                    dark_regions.append({
                        'region': region,
                        'enabled_services': 0,
                        'available_services': sum(1 for s in region_services if s['available']),
                        'total_services': len(region_services),
                        'services': region_services
                    })
            
            return dark_regions
            
        except Exception as e:
            logger.error(f"Failed to get dark regions for account {account_id}: {e}")
            return []
    
    def get_service_coverage_summary(self) -> Dict[str, Any]:
        """Get overall service coverage summary"""
        try:
            # This would typically be called with all account IDs
            # For now, return a template
            return {
                'total_combinations': 0,
                'enabled_combinations': 0,
                'coverage_percentage': 0.0,
                'dark_regions': [],
                'recommended_actions': [
                    'Enable Config in all regions',
                    'Enable Security Hub in all regions',
                    'Enable GuardDuty in all regions',
                    'Enable CloudTrail in all regions'
                ],
                'timestamp': datetime.now(timezone.utc).isoformat()
            }
            
        except Exception as e:
            logger.error(f"Failed to get service coverage summary: {e}")
            return {'error': str(e)}

