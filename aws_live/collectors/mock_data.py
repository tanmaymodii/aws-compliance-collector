#!/usr/bin/env python3
"""
Mock Data Collector for Free Tier Testing
Provides realistic mock data for controls that need resources we don't have
"""

import json
import boto3
from datetime import datetime, timezone, timedelta
from typing import Dict, Any, List
import random

class MockDataCollector:
    """Collects mock data for testing controls without real resources"""
    
    def __init__(self, session: boto3.Session):
        self.session = session
        self.s3 = session.client('s3')
        self.bucket_name = "aws-compliance-evidence-bucket"
    
    def collect_all(self) -> Dict[str, Any]:
        """Collect all mock data for testing"""
        return {
            'cognito': self._collect_cognito_mock_data(),
            'directconnect': self._collect_directconnect_mock_data(),
            'vpc': self._collect_vpc_mock_data(),
            'waf': self._collect_waf_mock_data(),
            'securityhub': self._collect_securityhub_mock_data(),
            'guardduty': self._collect_guardduty_mock_data(),
            'acm': self._collect_acm_mock_data(),
            'cloudfront': self._collect_cloudfront_mock_data(),
            'elbv2': self._collect_elbv2_mock_data(),
            'apigateway': self._collect_apigateway_mock_data(),
            'redshift': self._collect_redshift_mock_data(),
            'ecs': self._collect_ecs_mock_data(),
            'lambda': self._collect_lambda_mock_data(),
            'backup': self._collect_backup_mock_data(),
            'inspector': self._collect_inspector_mock_data()
        }
    
    def _collect_cognito_mock_data(self) -> Dict[str, Any]:
        """Mock Cognito data for AC-7, AC-19 controls"""
        return {
            'user_pools': [
                {
                    'Id': 'us-east-1_TestPool123',
                    'Name': 'fedramp-test-pool',
                    'MfaConfiguration': 'ON',
                    'Policies': {
                        'PasswordPolicy': {
                            'MinimumLength': 14,
                            'RequireUppercase': True,
                            'RequireLowercase': True,
                            'RequireNumbers': True,
                            'RequireSymbols': True
                        }
                    },
                    'UserPoolTags': {
                        'Environment': 'Test',
                        'Compliance': 'FedRAMP'
                    }
                }
            ],
            'users': [
                {
                    'Username': 'testuser1',
                    'UserStatus': 'CONFIRMED',
                    'Enabled': True,
                    'UserCreateDate': (datetime.now(timezone.utc) - timedelta(days=30)).isoformat(),
                    'UserLastModifiedDate': (datetime.now(timezone.utc) - timedelta(days=1)).isoformat(),
                    'MfaOptions': [
                        {
                            'DeliveryMedium': 'SMS',
                            'AttributeName': 'phone_number'
                        }
                    ]
                }
            ],
            'failed_logins': [
                {
                    'Username': 'testuser1',
                    'Timestamp': (datetime.now(timezone.utc) - timedelta(hours=2)).isoformat(),
                    'EventType': 'SignIn',
                    'Response': 'AuthenticationFailure',
                    'RiskDecision': 'NoRisk'
                }
            ]
        }
    
    def _collect_directconnect_mock_data(self) -> Dict[str, Any]:
        """Mock DirectConnect data for AC-18, AC-20 controls"""
        return {
            'connections': [
                {
                    'connectionId': 'dx-test-123',
                    'connectionName': 'fedramp-test-connection',
                    'connectionState': 'available',
                    'region': 'us-east-1',
                    'location': 'Equinix Ashburn',
                    'bandwidth': '1Gbps',
                    'vlan': 100,
                    'jumboFrameCapable': True,
                    'hasLogicalRedundancy': 'yes',
                    'tags': {
                        'Environment': 'Test',
                        'Compliance': 'FedRAMP'
                    }
                }
            ],
            'virtual_interfaces': [
                {
                    'virtualInterfaceId': 'dxvif-test123',
                    'connectionId': 'dx-test-123',
                    'virtualInterfaceType': 'private',
                    'virtualInterfaceState': 'available',
                    'vlan': 100,
                    'asn': 65000
                }
            ]
        }
    
    def _collect_vpc_mock_data(self) -> Dict[str, Any]:
        """Mock VPC data for AC-17, AC-20 controls"""
        return {
            'vpcs': [
                {
                    'VpcId': 'vpc-test123',
                    'State': 'available',
                    'CidrBlock': '10.0.0.0/16',
                    'IsDefault': False,
                    'Tags': [
                        {'Key': 'Name', 'Value': 'fedramp-test-vpc'},
                        {'Key': 'Environment', 'Value': 'Test'}
                    ]
                }
            ],
            'peering_connections': [
                {
                    'VpcPeeringConnectionId': 'pcx-test123',
                    'Status': {'Code': 'active'},
                    'AccepterVpcInfo': {
                        'VpcId': 'vpc-test123',
                        'Region': 'us-east-1',
                        'CidrBlock': '10.0.0.0/16'
                    },
                    'RequesterVpcInfo': {
                        'VpcId': 'vpc-test456',
                        'Region': 'us-west-2',
                        'CidrBlock': '10.1.0.0/16'
                    }
                }
            ],
            'vpn_connections': [
                {
                    'VpnConnectionId': 'vpn-test123',
                    'State': 'available',
                    'Type': 'ipsec.1',
                    'VpnGatewayId': 'vgw-test123',
                    'CustomerGatewayId': 'cgw-test123'
                }
            ]
        }
    
    def _collect_waf_mock_data(self) -> Dict[str, Any]:
        """Mock WAF data for SI-10 controls"""
        return {
            'web_acls': [
                {
                    'WebACLId': 'test-waf-123',
                    'Name': 'fedramp-test-waf',
                    'Rules': [
                        {
                            'Priority': 1,
                            'RuleId': 'test-rule-123',
                            'Action': {'Type': 'BLOCK'},
                            'Statement': {
                                'ManagedRuleGroupStatement': {
                                    'VendorName': 'AWS',
                                    'Name': 'AWSManagedRulesCommonRuleSet'
                                }
                            }
                        },
                        {
                            'Priority': 2,
                            'RuleId': 'test-rule-456',
                            'Action': {'Type': 'ALLOW'},
                            'Statement': {
                                'RateBasedStatement': {
                                    'Limit': 2000,
                                    'AggregateKeyType': 'IP'
                                }
                            }
                        }
                    ],
                    'DefaultAction': {'Type': 'BLOCK'},
                    'Rules': [
                        {
                            'Priority': 1,
                            'RuleId': 'test-rule-123',
                            'Action': {'Type': 'BLOCK'},
                            'Statement': {
                                'ManagedRuleGroupStatement': {
                                    'VendorName': 'AWS',
                                    'Name': 'AWSManagedRulesCommonRuleSet'
                                }
                            }
                        }
                    ]
                }
            ],
            'ip_sets': [
                {
                    'IPSetId': 'test-ipset-123',
                    'Name': 'fedramp-test-ipset',
                    'IPSetDescriptors': [
                        {'Type': 'IPV4', 'Value': '192.0.2.0/24'},
                        {'Type': 'IPV4', 'Value': '203.0.113.0/24'}
                    ]
                }
            ]
        }
    
    def _collect_securityhub_mock_data(self) -> Dict[str, Any]:
        """Mock Security Hub data for AU-6, SI-4 controls"""
        return {
            'findings': [
                {
                    'Id': 'test-finding-123',
                    'ProductArn': 'arn:aws:securityhub:us-east-1::product/aws/securityhub',
                    'GeneratorId': 'test-generator',
                    'AwsAccountId': '957103508532',
                    'Types': ['Software and Configuration Checks/Vulnerability'],
                    'CreatedAt': (datetime.now(timezone.utc) - timedelta(days=1)).isoformat(),
                    'UpdatedAt': datetime.now(timezone.utc).isoformat(),
                    'Severity': {'Label': 'HIGH'},
                    'Title': 'Test vulnerability finding',
                    'Description': 'Mock vulnerability finding for FedRAMP testing',
                    'Remediation': {
                        'Recommendation': {
                            'Text': 'Apply security patches immediately'
                        }
                    }
                },
                {
                    'Id': 'test-finding-456',
                    'ProductArn': 'arn:aws:securityhub:us-east-1::product/aws/securityhub',
                    'GeneratorId': 'test-generator-2',
                    'AwsAccountId': '957103508532',
                    'Types': ['Software and Configuration Checks/Industry and Regulatory Standards/FedRAMP'],
                    'CreatedAt': (datetime.now(timezone.utc) - timedelta(days=2)).isoformat(),
                    'UpdatedAt': (datetime.now(timezone.utc) - timedelta(hours=6)).isoformat(),
                    'Severity': {'Label': 'MEDIUM'},
                    'Title': 'Test compliance finding',
                    'Description': 'Mock compliance finding for FedRAMP testing'
                }
            ]
        }
    
    def _collect_guardduty_mock_data(self) -> Dict[str, Any]:
        """Mock GuardDuty data for SI-4 controls"""
        return {
            'findings': [
                {
                    'Id': 'test-gd-finding-123',
                    'AccountId': '957103508532',
                    'Region': 'us-east-1',
                    'Type': 'Recon:EC2/PortProbeUnprotectedPort',
                    'CreatedAt': (datetime.now(timezone.utc) - timedelta(hours=3)).isoformat(),
                    'Severity': 7.0,
                    'Title': 'Test GuardDuty finding',
                    'Description': 'Mock GuardDuty finding for FedRAMP testing',
                    'Service': {
                        'ServiceName': 'guardduty',
                        'Detection': {
                            'Result': 'SUSPICIOUS'
                        }
                    }
                }
            ]
        }
    
    def _collect_acm_mock_data(self) -> Dict[str, Any]:
        """Mock ACM data for SC-8, IA-8 controls"""
        return {
            'certificates': [
                {
                    'CertificateArn': 'arn:aws:acm:us-east-1:957103508532:certificate/test-cert-123',
                    'DomainName': 'test.example.com',
                    'Status': 'ISSUED',
                    'Type': 'AMAZON_ISSUED',
                    'KeyAlgorithm': 'RSA_2048',
                    'SignatureAlgorithm': 'SHA256WITHRSA',
                    'NotBefore': (datetime.now(timezone.utc) - timedelta(days=30)).isoformat(),
                    'NotAfter': (datetime.now(timezone.utc) + timedelta(days=335)).isoformat(),
                    'InUseBy': ['arn:aws:cloudfront::957103508532:distribution/test-dist-123']
                }
            ]
        }
    
    def _collect_cloudfront_mock_data(self) -> Dict[str, Any]:
        """Mock CloudFront data for SC-8 controls"""
        return {
            'distributions': [
                {
                    'Id': 'test-dist-123',
                    'Status': 'Deployed',
                    'DomainName': 'test123.cloudfront.net',
                    'Origins': {
                        'Quantity': 1,
                        'Items': [
                            {
                                'Id': 'test-origin-123',
                                'DomainName': 'test.example.com',
                                'CustomOriginConfig': {
                                    'HTTPPort': 80,
                                    'HTTPSPort': 443,
                                    'OriginProtocolPolicy': 'https-only'
                                }
                            }
                        ]
                    },
                    'DefaultCacheBehavior': {
                        'TargetOriginId': 'test-origin-123',
                        'ViewerProtocolPolicy': 'redirect-to-https',
                        'TrustedSigners': {
                            'Enabled': False
                        }
                    }
                }
            ]
        }
    
    def _collect_elbv2_mock_data(self) -> Dict[str, Any]:
        """Mock ELBv2 data for SC-8 controls"""
        return {
            'load_balancers': [
                {
                    'LoadBalancerArn': 'arn:aws:elasticloadbalancing:us-east-1:957103508532:loadbalancer/app/test-alb/1234567890',
                    'LoadBalancerName': 'fedramp-test-alb',
                    'Type': 'application',
                    'Scheme': 'internet-facing',
                    'State': {'Code': 'active'},
                    'SecurityGroups': ['sg-test123'],
                    'Listeners': [
                        {
                            'ListenerArn': 'arn:aws:elasticloadbalancing:us-east-1:957103508532:listener/app/test-alb/1234567890/1234567890',
                            'Port': 443,
                            'Protocol': 'HTTPS',
                            'SslPolicy': 'ELBSecurityPolicy-TLS-1-2-2017-01'
                        }
                    ]
                }
            ]
        }
    
    def _collect_apigateway_mock_data(self) -> Dict[str, Any]:
        """Mock API Gateway data for SC-8 controls"""
        return {
            'rest_apis': [
                {
                    'id': 'test-api-123',
                    'name': 'fedramp-test-api',
                    'description': 'Test API for FedRAMP compliance',
                    'createdDate': (datetime.now(timezone.utc) - timedelta(days=7)).isoformat(),
                    'endpointConfiguration': {
                        'types': ['REGIONAL']
                    },
                    'policy': json.dumps({
                        'Version': '2012-10-17',
                        'Statement': [
                            {
                                'Effect': 'Allow',
                                'Principal': '*',
                                'Action': 'execute-api:Invoke',
                                'Resource': 'arn:aws:execute-api:us-east-1:957103508532:test-api-123/*'
                            }
                        ]
                    })
                }
            ]
        }
    
    def _collect_redshift_mock_data(self) -> Dict[str, Any]:
        """Mock Redshift data for SC-8 controls"""
        return {
            'clusters': [
                {
                    'ClusterIdentifier': 'fedramp-test-cluster',
                    'NodeType': 'dc2.large',
                    'ClusterStatus': 'available',
                    'Encrypted': True,
                    'KmsKeyId': 'arn:aws:kms:us-east-1:957103508532:key/test-key-123',
                    'VpcSecurityGroups': [
                        {
                            'VpcSecurityGroupId': 'sg-test123',
                            'Status': 'active'
                        }
                    ],
                    'ClusterSubnetGroupName': 'test-subnet-group',
                    'PubliclyAccessible': False
                }
            ]
        }
    
    def _collect_ecs_mock_data(self) -> Dict[str, Any]:
        """Mock ECS data for SC-8, SC-39 controls"""
        return {
            'clusters': [
                {
                    'clusterArn': 'arn:aws:ecs:us-east-1:957103508532:cluster/fedramp-test-cluster',
                    'clusterName': 'fedramp-test-cluster',
                    'status': 'ACTIVE',
                    'runningTasksCount': 2,
                    'pendingTasksCount': 0,
                    'activeServicesCount': 1
                }
            ],
            'services': [
                {
                    'serviceArn': 'arn:aws:ecs:us-east-1:957103508532:service/fedramp-test-cluster/fedramp-test-service',
                    'serviceName': 'fedramp-test-service',
                    'clusterArn': 'arn:aws:ecs:us-east-1:957103508532:cluster/fedramp-test-cluster',
                    'status': 'ACTIVE',
                    'desiredCount': 2,
                    'runningCount': 2,
                    'taskDefinition': 'fedramp-test-task:1'
                }
            ],
            'tasks': [
                {
                    'taskArn': 'arn:aws:ecs:us-east-1:957103508532:task/fedramp-test-cluster/task-123',
                    'clusterArn': 'arn:aws:ecs:us-east-1:957103508532:cluster/fedramp-test-cluster',
                    'taskDefinitionArn': 'arn:aws:ecs:us-east-1:957103508532:task-definition/fedramp-test-task:1',
                    'lastStatus': 'RUNNING',
                    'desiredStatus': 'RUNNING',
                    'cpu': '256',
                    'memory': '512'
                }
            ]
        }
    
    def _collect_lambda_mock_data(self) -> Dict[str, Any]:
        """Mock Lambda data for SC-8, SC-39 controls"""
        return {
            'functions': [
                {
                    'FunctionName': 'fedramp-test-function',
                    'FunctionArn': 'arn:aws:lambda:us-east-1:957103508532:function:fedramp-test-function',
                    'Runtime': 'python3.9',
                    'Role': 'arn:aws:iam::957103508532:role/lambda-execution-role',
                    'Handler': 'index.handler',
                    'CodeSize': 1024,
                    'Description': 'Test function for FedRAMP compliance',
                    'Timeout': 30,
                    'MemorySize': 128,
                    'LastModified': (datetime.now(timezone.utc) - timedelta(days=1)).isoformat(),
                    'CodeSha256': 'test-sha256-hash',
                    'Version': '$LATEST',
                    'VpcConfig': {
                        'VpcId': 'vpc-test123',
                        'SubnetIds': ['subnet-test123'],
                        'SecurityGroupIds': ['sg-test123']
                    },
                    'Environment': {
                        'Variables': {
                            'ENVIRONMENT': 'test',
                            'COMPLIANCE': 'fedramp'
                        }
                    }
                }
            ]
        }
    
    def _collect_backup_mock_data(self) -> Dict[str, Any]:
        """Mock Backup data for CP-10 controls"""
        return {
            'backup_vaults': [
                {
                    'BackupVaultName': 'fedramp-test-vault',
                    'BackupVaultArn': 'arn:aws:backup:us-east-1:957103508532:backup-vault:fedramp-test-vault',
                    'CreationDate': (datetime.now(timezone.utc) - timedelta(days=30)).isoformat(),
                    'NumberOfRecoveryPoints': 15
                }
            ],
            'backup_plans': [
                {
                    'BackupPlanId': 'test-plan-123',
                    'BackupPlanName': 'fedramp-test-plan',
                    'BackupPlanArn': 'arn:aws:backup:us-east-1:957103508532:backup-plan:test-plan-123',
                    'CreationDate': (datetime.now(timezone.utc) - timedelta(days=30)).isoformat(),
                    'Rules': [
                        {
                            'RuleName': 'daily-backup',
                            'TargetBackupVaultName': 'fedramp-test-vault',
                            'ScheduleExpression': 'cron(0 2 * * ? *)',
                            'Lifecycle': {
                                'DeleteAfterDays': 30
                            }
                        }
                    ]
                }
            ],
            'recovery_points': [
                {
                    'RecoveryPointArn': 'arn:aws:backup:us-east-1:957103508532:recovery-point:test-rp-123',
                    'BackupVaultName': 'fedramp-test-vault',
                    'CreationDate': (datetime.now(timezone.utc) - timedelta(days=1)).isoformat(),
                    'Status': 'COMPLETED',
                    'ResourceType': 'EBS'
                }
            ]
        }
    
    def _collect_inspector_mock_data(self) -> Dict[str, Any]:
        """Mock Inspector data for RA-5, SI-2 controls"""
        return {
            'assessments': [
                {
                    'assessmentArn': 'arn:aws:inspector2:us-east-1:957103508532:assessment/test-assessment-123',
                    'assessmentName': 'fedramp-test-assessment',
                    'status': 'ENABLED',
                    'duration': 3600,
                    'rulesPackageArns': [
                        'arn:aws:inspector2:us-east-1::rulespackage/0'
                    ],
                    'createdAt': (datetime.now(timezone.utc) - timedelta(days=7)).isoformat()
                }
            ],
            'findings': [
                {
                    'findingArn': 'arn:aws:inspector2:us-east-1:957103508532:finding/test-finding-123',
                    'assessmentArn': 'arn:aws:inspector2:us-east-1:957103508532:assessment/test-assessment-123',
                    'severity': 'HIGH',
                    'status': 'ACTIVE',
                    'title': 'Test vulnerability finding',
                    'description': 'Mock vulnerability finding for FedRAMP testing',
                    'remediation': {
                        'recommendation': {
                            'text': 'Apply security patches immediately'
                        }
                    },
                    'createdAt': (datetime.now(timezone.utc) - timedelta(days=1)).isoformat()
                }
            ]
        }


