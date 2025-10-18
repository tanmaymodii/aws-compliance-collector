"""
Role Hardening - Enhanced security for cross-account roles
"""
import boto3
import logging
from datetime import datetime, timezone
from typing import Dict, Any, List, Optional
import json

logger = logging.getLogger(__name__)

class RoleHardening:
    def __init__(self, session: boto3.Session):
        self.session = session
        self.iam = session.client('iam')
        self.sts = session.client('sts')
        self.cloudtrail = session.client('cloudtrail')
        self.cloudwatch = session.client('cloudwatch')
    
    def create_hardened_role_policy(self, 
                                  role_name: str,
                                  external_id: str,
                                  source_account_id: str,
                                  allowed_regions: List[str] = None) -> Dict[str, Any]:
        """Create a hardened cross-account role policy"""
        try:
            if not allowed_regions:
                allowed_regions = ['us-east-1', 'us-west-2', 'eu-west-1']
            
            # Create trust policy with ExternalId
            trust_policy = {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Principal": {
                            "AWS": f"arn:aws:iam::{source_account_id}:root"
                        },
                        "Action": "sts:AssumeRole",
                        "Condition": {
                            "StringEquals": {
                                "sts:ExternalId": external_id
                            },
                            "StringLike": {
                                "aws:RequestedRegion": allowed_regions
                            }
                        }
                    }
                ]
            }
            
            # Create permissions policy
            permissions_policy = {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Action": [
                            "iam:GetAccountSummary",
                            "iam:ListUsers",
                            "iam:ListPolicies",
                            "iam:GetPolicy",
                            "iam:GetPolicyVersion",
                            "iam:ListAttachedUserPolicies",
                            "iam:ListUserPolicies",
                            "iam:GetUserPolicy",
                            "iam:ListGroupsForUser",
                            "iam:ListUserTags",
                            "iam:GetUser",
                            "iam:ListAccessKeys",
                            "iam:ListMFADevices"
                        ],
                        "Resource": "*"
                    },
                    {
                        "Effect": "Allow",
                        "Action": [
                            "s3:ListAllMyBuckets",
                            "s3:GetBucketLocation",
                            "s3:GetBucketVersioning",
                            "s3:GetBucketEncryption",
                            "s3:GetBucketPublicAccessBlock",
                            "s3:GetBucketPolicy",
                            "s3:GetBucketTagging",
                            "s3:GetBucketAcl",
                            "s3:GetBucketLogging",
                            "s3:GetBucketNotification",
                            "s3:GetBucketWebsite",
                            "s3:GetBucketCors",
                            "s3:GetBucketLifecycleConfiguration",
                            "s3:GetBucketReplication",
                            "s3:GetBucketRequestPayment",
                            "s3:GetBucketTagging",
                            "s3:GetBucketVersioning",
                            "s3:GetBucketWebsite"
                        ],
                        "Resource": "*"
                    },
                    {
                        "Effect": "Allow",
                        "Action": [
                            "ec2:DescribeInstances",
                            "ec2:DescribeVolumes",
                            "ec2:DescribeSecurityGroups",
                            "ec2:DescribeVpcs",
                            "ec2:DescribeSnapshots",
                            "ec2:DescribeImages",
                            "ec2:DescribeKeyPairs",
                            "ec2:DescribeNetworkInterfaces",
                            "ec2:DescribeSubnets",
                            "ec2:DescribeRouteTables",
                            "ec2:DescribeInternetGateways",
                            "ec2:DescribeVpcPeeringConnections",
                            "ec2:DescribeNetworkAcls",
                            "ec2:DescribePlacementGroups",
                            "ec2:DescribeRegions",
                            "ec2:DescribeAvailabilityZones"
                        ],
                        "Resource": "*"
                    },
                    {
                        "Effect": "Allow",
                        "Action": [
                            "rds:DescribeDBInstances",
                            "rds:DescribeDBSnapshots",
                            "rds:DescribeDBClusters",
                            "rds:DescribeDBClusterSnapshots",
                            "rds:DescribeDBEngineVersions",
                            "rds:DescribeDBParameterGroups",
                            "rds:DescribeDBSubnetGroups",
                            "rds:DescribeDBSecurityGroups",
                            "rds:DescribeDBClusterParameterGroups",
                            "rds:DescribeDBClusterSnapshots",
                            "rds:DescribeDBInstances",
                            "rds:DescribeDBSnapshots"
                        ],
                        "Resource": "*"
                    },
                    {
                        "Effect": "Allow",
                        "Action": [
                            "kms:DescribeKey",
                            "kms:GetKeyRotationStatus",
                            "kms:ListKeys",
                            "kms:ListResourceTags",
                            "kms:DescribeKey",
                            "kms:GetKeyPolicy"
                        ],
                        "Resource": "*"
                    },
                    {
                        "Effect": "Allow",
                        "Action": [
                            "cloudtrail:DescribeTrails",
                            "cloudtrail:GetTrailStatus",
                            "cloudtrail:GetEventSelectors",
                            "cloudtrail:GetInsightSelectors",
                            "cloudtrail:GetTrail",
                            "cloudtrail:ListTrails"
                        ],
                        "Resource": "*"
                    },
                    {
                        "Effect": "Allow",
                        "Action": [
                            "config:DescribeConfigurationRecorders",
                            "config:DescribeConfigurationRecorderStatus",
                            "config:DescribeConfigRules",
                            "config:DescribeConfigRuleEvaluationStatus",
                            "config:GetComplianceDetailsByConfigRule",
                            "config:GetComplianceDetailsByResource",
                            "config:GetComplianceSummaryByConfigRule",
                            "config:GetComplianceSummaryByResource",
                            "config:GetDiscoveredResourceCounts",
                            "config:ListDiscoveredResources",
                            "config:GetResourceConfigHistory",
                            "config:GetAggregateComplianceDetailsByConfigRule",
                            "config:GetAggregateComplianceSummaryByConfigRule",
                            "config:GetAggregateComplianceSummaryByResource",
                            "config:GetAggregateResourceConfig",
                            "config:ListAggregateDiscoveredResources"
                        ],
                        "Resource": "*"
                    },
                    {
                        "Effect": "Allow",
                        "Action": [
                            "securityhub:GetFindings",
                            "securityhub:GetInsights",
                            "securityhub:ListFindings",
                            "securityhub:ListInsights",
                            "securityhub:DescribeHub",
                            "securityhub:GetEnabledStandards",
                            "securityhub:GetStandardsControl",
                            "securityhub:ListEnabledProductsForImport",
                            "securityhub:ListInvitations",
                            "securityhub:ListMembers",
                            "securityhub:ListOrganizationAdminAccounts",
                            "securityhub:ListStandardsControlAssociations"
                        ],
                        "Resource": "*"
                    },
                    {
                        "Effect": "Allow",
                        "Action": [
                            "guardduty:ListDetectors",
                            "guardduty:GetDetector",
                            "guardduty:ListFindings",
                            "guardduty:GetFindings",
                            "guardduty:ListMembers",
                            "guardduty:GetMembers",
                            "guardduty:ListInvitations",
                            "guardduty:GetInvitationsCount"
                        ],
                        "Resource": "*"
                    },
                    {
                        "Effect": "Allow",
                        "Action": [
                            "logs:DescribeLogGroups",
                            "logs:DescribeLogStreams",
                            "logs:GetLogEvents",
                            "logs:ListTagsLogGroup",
                            "logs:DescribeResourcePolicies",
                            "logs:DescribeDestinations",
                            "logs:DescribeExportTasks",
                            "logs:DescribeMetricFilters",
                            "logs:DescribeQueries",
                            "logs:DescribeQueryDefinitions",
                            "logs:DescribeSubscriptionFilters"
                        ],
                        "Resource": "*"
                    },
                    {
                        "Effect": "Allow",
                        "Action": [
                            "wafv2:ListWebACLs",
                            "wafv2:GetWebACL",
                            "wafv2:GetWebACLForResource",
                            "wafv2:ListResourcesForWebACL",
                            "wafv2:ListRuleGroups",
                            "wafv2:GetRuleGroup",
                            "wafv2:ListIPSets",
                            "wafv2:GetIPSet",
                            "wafv2:ListRegexPatternSets",
                            "wafv2:GetRegexPatternSet",
                            "wafv2:ListManagedRuleSets",
                            "wafv2:GetManagedRuleSet"
                        ],
                        "Resource": "*"
                    },
                    {
                        "Effect": "Allow",
                        "Action": [
                            "route53:ListHostedZones",
                            "route53:GetHostedZone",
                            "route53:ListResourceRecordSets",
                            "route53:GetChange",
                            "route53:GetDNSSEC",
                            "route53:ListDNSSECKeys",
                            "route53:GetHealthCheck",
                            "route53:ListHealthChecks"
                        ],
                        "Resource": "*"
                    },
                    {
                        "Effect": "Allow",
                        "Action": [
                            "ssm:ListComplianceSummaries",
                            "ssm:ListComplianceItems",
                            "ssm:DescribeInstanceInformation",
                            "ssm:ListAssociations",
                            "ssm:GetDocument",
                            "ssm:DescribeDocument",
                            "ssm:ListDocuments"
                        ],
                        "Resource": "*"
                    },
                    {
                        "Effect": "Allow",
                        "Action": [
                            "elbv2:DescribeLoadBalancers",
                            "elbv2:DescribeTargetGroups",
                            "elbv2:DescribeListeners",
                            "elbv2:DescribeRules",
                            "elbv2:DescribeTargetHealth"
                        ],
                        "Resource": "*"
                    },
                    {
                        "Effect": "Allow",
                        "Action": [
                            "apigateway:GET"
                        ],
                        "Resource": "*"
                    },
                    {
                        "Effect": "Allow",
                        "Action": [
                            "cloudfront:ListDistributions",
                            "cloudfront:GetDistribution",
                            "cloudfront:GetDistributionConfig",
                            "cloudfront:ListCloudFrontOriginAccessIdentities",
                            "cloudfront:GetCloudFrontOriginAccessIdentity",
                            "cloudfront:ListStreamingDistributions",
                            "cloudfront:GetStreamingDistribution"
                        ],
                        "Resource": "*"
                    }
                ]
            }
            
            return {
                'trust_policy': trust_policy,
                'permissions_policy': permissions_policy,
                'external_id': external_id,
                'allowed_regions': allowed_regions,
                'created_at': datetime.now(timezone.utc).isoformat()
            }
            
        except Exception as e:
            logger.error(f"Failed to create hardened role policy: {e}")
            raise
    
    def create_role(self, role_name: str, policy_document: Dict[str, Any]) -> str:
        """Create the IAM role with hardened policies"""
        try:
            # Create the role
            response = self.iam.create_role(
                RoleName=role_name,
                AssumeRolePolicyDocument=json.dumps(policy_document['trust_policy']),
                Description=f'AWS Live Compliance read-only role (hardened)',
                MaxSessionDuration=3600  # 1 hour max session
            )
            
            role_arn = response['Role']['Arn']
            
            # Attach the permissions policy
            self.iam.put_role_policy(
                RoleName=role_name,
                PolicyName=f'{role_name}-Permissions',
                PolicyDocument=json.dumps(policy_document['permissions_policy'])
            )
            
            # Add additional security policies
            self._attach_security_policies(role_name)
            
            logger.info(f"Created hardened role {role_name}: {role_arn}")
            return role_arn
            
        except Exception as e:
            logger.error(f"Failed to create role {role_name}: {e}")
            raise
    
    def _attach_security_policies(self, role_name: str):
        """Attach additional security policies to the role"""
        try:
            # Attach AWS managed security audit policy
            self.iam.attach_role_policy(
                RoleName=role_name,
                PolicyArn='arn:aws:iam::aws:policy/SecurityAudit'
            )
            
            # Attach read-only access policy
            self.iam.attach_role_policy(
                RoleName=role_name,
                PolicyArn='arn:aws:iam::aws:policy/ReadOnlyAccess'
            )
            
            # Create and attach a custom policy for CloudTrail Lake
            lake_policy = {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Action": [
                            "cloudtrail:StartQuery",
                            "cloudtrail:GetQueryResults",
                            "cloudtrail:DescribeQuery",
                            "cloudtrail:ListQueries",
                            "cloudtrail:StopQuery"
                        ],
                        "Resource": "*"
                    }
                ]
            }
            
            self.iam.put_role_policy(
                RoleName=role_name,
                PolicyName=f'{role_name}-CloudTrailLake',
                PolicyDocument=json.dumps(lake_policy)
            )
            
        except Exception as e:
            logger.error(f"Failed to attach security policies to {role_name}: {e}")
    
    def monitor_role_usage(self, role_arn: str) -> Dict[str, Any]:
        """Monitor role usage and detect anomalies"""
        try:
            # Get role usage from CloudTrail
            end_time = datetime.now(timezone.utc)
            start_time = end_time - timedelta(days=7)  # Last 7 days
            
            response = self.cloudtrail.lookup_events(
                LookupAttributes=[
                    {
                        'AttributeKey': 'EventName',
                        'AttributeValue': 'AssumeRole'
                    }
                ],
                StartTime=start_time,
                EndTime=end_time
            )
            
            # Analyze role usage
            role_usage = {
                'role_arn': role_arn,
                'total_assumptions': 0,
                'unique_principals': set(),
                'source_ips': set(),
                'regions': set(),
                'anomalies': []
            }
            
            for event in response.get('Events', []):
                if role_arn in event.get('CloudTrailEvent', ''):
                    role_usage['total_assumptions'] += 1
                    
                    # Parse CloudTrail event
                    try:
                        event_detail = json.loads(event['CloudTrailEvent'])
                        user_identity = event_detail.get('userIdentity', {})
                        source_ip = event_detail.get('sourceIPAddress', '')
                        aws_region = event_detail.get('awsRegion', '')
                        
                        role_usage['unique_principals'].add(user_identity.get('arn', ''))
                        role_usage['source_ips'].add(source_ip)
                        role_usage['regions'].add(aws_region)
                        
                    except json.JSONDecodeError:
                        continue
            
            # Convert sets to lists for JSON serialization
            role_usage['unique_principals'] = list(role_usage['unique_principals'])
            role_usage['source_ips'] = list(role_usage['source_ips'])
            role_usage['regions'] = list(role_usage['regions'])
            
            # Detect anomalies
            if len(role_usage['unique_principals']) > 5:
                role_usage['anomalies'].append('High number of unique principals')
            
            if len(role_usage['source_ips']) > 10:
                role_usage['anomalies'].append('High number of source IPs')
            
            if role_usage['total_assumptions'] > 100:
                role_usage['anomalies'].append('High assumption frequency')
            
            return role_usage
            
        except Exception as e:
            logger.error(f"Failed to monitor role usage for {role_arn}: {e}")
            return {'error': str(e)}
    
    def create_cloudwatch_alarms(self, role_arn: str) -> List[str]:
        """Create CloudWatch alarms for role monitoring"""
        try:
            alarm_names = []
            
            # Alarm for unexpected principals
            alarm_name = f'AWSLiveCompliance-UnexpectedPrincipal-{role_arn.split("/")[-1]}'
            self.cloudwatch.put_metric_alarm(
                AlarmName=alarm_name,
                AlarmDescription='Alert on unexpected principals assuming compliance role',
                MetricName='AssumeRole',
                Namespace='AWS/Compliance',
                Statistic='Sum',
                Period=300,
                EvaluationPeriods=1,
                Threshold=5.0,
                ComparisonOperator='GreaterThanThreshold',
                Dimensions=[
                    {
                        'Name': 'RoleArn',
                        'Value': role_arn
                    }
                ]
            )
            alarm_names.append(alarm_name)
            
            # Alarm for high frequency assumptions
            alarm_name = f'AWSLiveCompliance-HighFrequency-{role_arn.split("/")[-1]}'
            self.cloudwatch.put_metric_alarm(
                AlarmName=alarm_name,
                AlarmDescription='Alert on high frequency role assumptions',
                MetricName='AssumeRole',
                Namespace='AWS/Compliance',
                Statistic='Sum',
                Period=300,
                EvaluationPeriods=2,
                Threshold=20.0,
                ComparisonOperator='GreaterThanThreshold',
                Dimensions=[
                    {
                        'Name': 'RoleArn',
                        'Value': role_arn
                    }
                ]
            )
            alarm_names.append(alarm_name)
            
            logger.info(f"Created {len(alarm_names)} CloudWatch alarms for role {role_arn}")
            return alarm_names
            
        except Exception as e:
            logger.error(f"Failed to create CloudWatch alarms for {role_arn}: {e}")
            return []
    
    def validate_role_permissions(self, role_arn: str) -> Dict[str, Any]:
        """Validate that the role has the correct permissions"""
        try:
            # Assume the role to test permissions
            sts = boto3.client('sts')
            response = sts.assume_role(
                RoleArn=role_arn,
                RoleSessionName='CompliancePermissionTest',
                ExternalId='test-external-id'  # This should be configured
            )
            
            credentials = response['Credentials']
            test_session = boto3.Session(
                aws_access_key_id=credentials['AccessKeyId'],
                aws_secret_access_key=credentials['SecretAccessKey'],
                aws_session_token=credentials['SessionToken']
            )
            
            # Test key permissions
            permission_tests = {
                'iam': self._test_iam_permissions(test_session),
                's3': self._test_s3_permissions(test_session),
                'ec2': self._test_ec2_permissions(test_session),
                'config': self._test_config_permissions(test_session),
                'kms': self._test_kms_permissions(test_session)
            }
            
            return {
                'role_arn': role_arn,
                'permission_tests': permission_tests,
                'overall_success': all(test['success'] for test in permission_tests.values()),
                'timestamp': datetime.now(timezone.utc).isoformat()
            }
            
        except Exception as e:
            logger.error(f"Failed to validate role permissions for {role_arn}: {e}")
            return {'error': str(e)}
    
    def _test_iam_permissions(self, session: boto3.Session) -> Dict[str, Any]:
        """Test IAM permissions"""
        try:
            iam = session.client('iam')
            iam.get_account_summary()
            iam.list_users(MaxItems=1)
            return {'success': True, 'message': 'IAM permissions working'}
        except Exception as e:
            return {'success': False, 'message': str(e)}
    
    def _test_s3_permissions(self, session: boto3.Session) -> Dict[str, Any]:
        """Test S3 permissions"""
        try:
            s3 = session.client('s3')
            s3.list_buckets()
            return {'success': True, 'message': 'S3 permissions working'}
        except Exception as e:
            return {'success': False, 'message': str(e)}
    
    def _test_ec2_permissions(self, session: boto3.Session) -> Dict[str, Any]:
        """Test EC2 permissions"""
        try:
            ec2 = session.client('ec2')
            ec2.describe_instances(MaxResults=1)
            return {'success': True, 'message': 'EC2 permissions working'}
        except Exception as e:
            return {'success': False, 'message': str(e)}
    
    def _test_config_permissions(self, session: boto3.Session) -> Dict[str, Any]:
        """Test Config permissions"""
        try:
            config = session.client('config')
            config.describe_configuration_recorders()
            return {'success': True, 'message': 'Config permissions working'}
        except Exception as e:
            return {'success': False, 'message': str(e)}
    
    def _test_kms_permissions(self, session: boto3.Session) -> Dict[str, Any]:
        """Test KMS permissions"""
        try:
            kms = session.client('kms')
            kms.list_keys()
            return {'success': True, 'message': 'KMS permissions working'}
        except Exception as e:
            return {'success': False, 'message': str(e)}

