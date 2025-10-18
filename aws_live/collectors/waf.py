"""
WAF Collector - Collects Web Application Firewall data
"""
import boto3
import logging
from datetime import datetime, timezone
from typing import Dict, Any, List

logger = logging.getLogger(__name__)

class WAFCollector:
    def __init__(self, session: boto3.Session):
        self.session = session
        self.wafv2 = session.client('wafv2')
        self.elbv2 = session.client('elbv2')
        self.apigateway = session.client('apigateway')
        self.cloudfront = session.client('cloudfront')
    
    def collect_all(self) -> Dict[str, Any]:
        """Collect all WAF data"""
        try:
            return {
                'waf': {
                    'web_acls': self._collect_web_acls(),
                    'alb_associations': self._collect_alb_associations(),
                    'apigateway_associations': self._collect_apigateway_associations(),
                    'cloudfront_associations': self._collect_cloudfront_associations()
                }
            }
        except Exception as e:
            logger.error(f"Failed to collect WAF data: {e}")
            return {'waf': {'error': str(e)}}
    
    def _collect_web_acls(self) -> List[Dict[str, Any]]:
        """Collect Web ACLs from all regions"""
        try:
            # Get all regions
            regions = self.session.get_available_regions('wafv2')
            all_web_acls = []
            
            for region in regions:
                try:
                    wafv2 = self.session.client('wafv2', region_name=region)
                    
                    # Regional Web ACLs
                    regional_response = wafv2.list_web_acls(Scope='REGIONAL')
                    for acl in regional_response.get('WebACLs', []):
                        acl['Region'] = region
                        acl['Scope'] = 'REGIONAL'
                        all_web_acls.append(acl)
                    
                    # CloudFront Web ACLs (only in us-east-1)
                    if region == 'us-east-1':
                        cloudfront_response = wafv2.list_web_acls(Scope='CLOUDFRONT')
                        for acl in cloudfront_response.get('WebACLs', []):
                            acl['Region'] = region
                            acl['Scope'] = 'CLOUDFRONT'
                            all_web_acls.append(acl)
                            
                except Exception as e:
                    logger.warning(f"Failed to collect WAF data from {region}: {e}")
                    continue
            
            return all_web_acls
        except Exception as e:
            logger.error(f"Failed to collect Web ACLs: {e}")
            return []
    
    def _collect_alb_associations(self) -> List[Dict[str, Any]]:
        """Collect ALB Web ACL associations"""
        try:
            regions = self.session.get_available_regions('elbv2')
            all_associations = []
            
            for region in regions:
                try:
                    elbv2 = self.session.client('elbv2', region_name=region)
                    wafv2 = self.session.client('wafv2', region_name=region)
                    
                    # Get all load balancers
                    paginator = elbv2.get_paginator('describe_load_balancers')
                    for page in paginator.paginate():
                        for lb in page.get('LoadBalancers', []):
                            if lb.get('Scheme') == 'internet-facing':
                                # Check for Web ACL association
                                try:
                                    response = wafv2.get_web_acl_for_resource(
                                        ResourceArn=lb['LoadBalancerArn']
                                    )
                                    association = {
                                        'LoadBalancerArn': lb['LoadBalancerArn'],
                                        'LoadBalancerName': lb['LoadBalancerName'],
                                        'Scheme': lb['Scheme'],
                                        'Region': region,
                                        'WebACLArn': response.get('WebACL', {}).get('ARN'),
                                        'WebACLName': response.get('WebACL', {}).get('Name'),
                                        'WebACLAttached': True
                                    }
                                except wafv2.exceptions.WAFNonexistentItemException:
                                    association = {
                                        'LoadBalancerArn': lb['LoadBalancerArn'],
                                        'LoadBalancerName': lb['LoadBalancerName'],
                                        'Scheme': lb['Scheme'],
                                        'Region': region,
                                        'WebACLArn': None,
                                        'WebACLName': None,
                                        'WebACLAttached': False
                                    }
                                except Exception as e:
                                    logger.warning(f"Failed to check WAF association for {lb['LoadBalancerArn']}: {e}")
                                    association = {
                                        'LoadBalancerArn': lb['LoadBalancerArn'],
                                        'LoadBalancerName': lb['LoadBalancerName'],
                                        'Scheme': lb['Scheme'],
                                        'Region': region,
                                        'WebACLAttached': False,
                                        'Error': str(e)
                                    }
                                
                                all_associations.append(association)
                                
                except Exception as e:
                    logger.warning(f"Failed to collect ALB associations from {region}: {e}")
                    continue
            
            return all_associations
        except Exception as e:
            logger.error(f"Failed to collect ALB associations: {e}")
            return []
    
    def _collect_apigateway_associations(self) -> List[Dict[str, Any]]:
        """Collect API Gateway Web ACL associations"""
        try:
            regions = self.session.get_available_regions('apigateway')
            all_associations = []
            
            for region in regions:
                try:
                    apigateway = self.session.client('apigateway', region_name=region)
                    wafv2 = self.session.client('wafv2', region_name=region)
                    
                    # Get all REST APIs
                    response = apigateway.get_rest_apis()
                    for api in response.get('items', []):
                        api_arn = f"arn:aws:apigateway:{region}::/restapis/{api['id']}"
                        
                        # Check for Web ACL association
                        try:
                            waf_response = wafv2.get_web_acl_for_resource(ResourceArn=api_arn)
                            association = {
                                'ApiId': api['id'],
                                'ApiName': api['name'],
                                'Region': region,
                                'WebACLArn': waf_response.get('WebACL', {}).get('ARN'),
                                'WebACLName': waf_response.get('WebACL', {}).get('Name'),
                                'WebACLAttached': True
                            }
                        except wafv2.exceptions.WAFNonexistentItemException:
                            association = {
                                'ApiId': api['id'],
                                'ApiName': api['name'],
                                'Region': region,
                                'WebACLArn': None,
                                'WebACLName': None,
                                'WebACLAttached': False
                            }
                        except Exception as e:
                            logger.warning(f"Failed to check WAF association for API {api['id']}: {e}")
                            association = {
                                'ApiId': api['id'],
                                'ApiName': api['name'],
                                'Region': region,
                                'WebACLAttached': False,
                                'Error': str(e)
                            }
                        
                        all_associations.append(association)
                        
                except Exception as e:
                    logger.warning(f"Failed to collect API Gateway associations from {region}: {e}")
                    continue
            
            return all_associations
        except Exception as e:
            logger.error(f"Failed to collect API Gateway associations: {e}")
            return []
    
    def _collect_cloudfront_associations(self) -> List[Dict[str, Any]]:
        """Collect CloudFront Web ACL associations"""
        try:
            # CloudFront is global, only check us-east-1
            wafv2 = self.session.client('wafv2', region_name='us-east-1')
            cloudfront = self.session.client('cloudfront')
            
            all_associations = []
            
            # Get all distributions
            paginator = cloudfront.get_paginator('list_distributions')
            for page in paginator.paginate():
                for dist in page.get('DistributionList', {}).get('Items', []):
                    dist_arn = f"arn:aws:cloudfront::{self.session.client('sts').get_caller_identity()['Account']}:distribution/{dist['Id']}"
                    
                    # Check for Web ACL association
                    try:
                        waf_response = wafv2.get_web_acl_for_resource(ResourceArn=dist_arn)
                        association = {
                            'DistributionId': dist['Id'],
                            'DomainName': dist['DomainName'],
                            'Status': dist['Status'],
                            'WebACLArn': waf_response.get('WebACL', {}).get('ARN'),
                            'WebACLName': waf_response.get('WebACL', {}).get('Name'),
                            'WebACLAttached': True
                        }
                    except wafv2.exceptions.WAFNonexistentItemException:
                        association = {
                            'DistributionId': dist['Id'],
                            'DomainName': dist['DomainName'],
                            'Status': dist['Status'],
                            'WebACLArn': None,
                            'WebACLName': None,
                            'WebACLAttached': False
                        }
                    except Exception as e:
                        logger.warning(f"Failed to check WAF association for distribution {dist['Id']}: {e}")
                        association = {
                            'DistributionId': dist['Id'],
                            'DomainName': dist['DomainName'],
                            'Status': dist['Status'],
                            'WebACLAttached': False,
                            'Error': str(e)
                        }
                    
                    all_associations.append(association)
            
            return all_associations
        except Exception as e:
            logger.error(f"Failed to collect CloudFront associations: {e}")
            return []
    
    def check_waf_coverage(self, resource_arn: str) -> Dict[str, Any]:
        """Check WAF coverage for a specific resource"""
        try:
            wafv2 = self.session.client('wafv2')
            
            try:
                response = wafv2.get_web_acl_for_resource(ResourceArn=resource_arn)
                web_acl = response.get('WebACL', {})
                
                return {
                    'resource_arn': resource_arn,
                    'web_acl_attached': True,
                    'web_acl_arn': web_acl.get('ARN'),
                    'web_acl_name': web_acl.get('Name'),
                    'web_acl_id': web_acl.get('Id'),
                    'compliance_status': 'PASS',
                    'reason': f'WAF Web ACL "{web_acl.get("Name")}" is attached'
                }
                
            except wafv2.exceptions.WAFNonexistentItemException:
                return {
                    'resource_arn': resource_arn,
                    'web_acl_attached': False,
                    'web_acl_arn': None,
                    'web_acl_name': None,
                    'web_acl_id': None,
                    'compliance_status': 'FAIL',
                    'reason': 'No WAF Web ACL attached to internet-facing resource'
                }
                
        except Exception as e:
            logger.error(f"Failed to check WAF coverage for {resource_arn}: {e}")
            return {
                'resource_arn': resource_arn,
                'web_acl_attached': False,
                'compliance_status': 'UNKNOWN',
                'reason': f'Error checking WAF coverage: {str(e)}'
            }

