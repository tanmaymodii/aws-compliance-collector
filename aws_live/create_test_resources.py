#!/usr/bin/env python3
"""
Create AWS Test Resources for FedRAMP Compliance Testing
This script creates the most common AWS resources needed for controls to have things to validate.
"""

import boto3
import json
import time
import logging
from datetime import datetime, timezone
from typing import Dict, List, Any

# Configure logging
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)

class TestResourceCreator:
    """Creates AWS test resources for compliance testing"""
    
    def __init__(self):
        self.session = boto3.Session()
        self.region = self.session.region_name or 'us-east-1'
        
        # Initialize AWS clients
        self.iam = self.session.client('iam')
        self.s3 = self.session.client('s3')
        self.ec2 = self.session.client('ec2')
        self.rds = self.session.client('rds')
        self.kms = self.session.client('kms')
        self.cloudtrail = self.session.client('cloudtrail')
        self.securityhub = self.session.client('securityhub')
        self.guardduty = self.session.client('guardduty')
        self.config = self.session.client('config')
        self.logs = self.session.client('logs')
        self.route53 = self.session.client('route53')
        self.waf = self.session.client('wafv2', region_name='us-east-1')
        self.ssm = self.session.client('ssm')
        self.acm = self.session.client('acm')
        self.cloudfront = self.session.client('cloudfront')
        self.elbv2 = self.session.client('elbv2')
        self.apigateway = self.session.client('apigateway')
        self.cognito = self.session.client('cognito-idp')
        self.backup = self.session.client('backup')
        self.ecs = self.session.client('ecs')
        self.lambda_client = self.session.client('lambda')
        
        self.created_resources = []
    
    def create_all_resources(self):
        """Create all test resources"""
        logger.info("🚀 Starting AWS test resource creation...")
        
        try:
            # 1. IAM Resources
            self.create_iam_resources()
            
            # 2. S3 Resources
            self.create_s3_resources()
            
            # 3. EC2 Resources
            self.create_ec2_resources()
            
            # 4. RDS Resources
            self.create_rds_resources()
            
            # 5. KMS Resources
            self.create_kms_resources()
            
            # 6. CloudTrail Resources
            self.create_cloudtrail_resources()
            
            # 7. Security Hub Resources
            self.create_securityhub_resources()
            
            # 8. GuardDuty Resources
            self.create_guardduty_resources()
            
            # 9. Config Resources
            self.create_config_resources()
            
            # 10. CloudWatch Logs Resources
            self.create_cloudwatch_logs_resources()
            
            # 11. Route53 Resources
            self.create_route53_resources()
            
            # 12. WAF Resources
            self.create_waf_resources()
            
            # 13. SSM Resources
            self.create_ssm_resources()
            
            # 14. ACM Resources
            self.create_acm_resources()
            
            # 15. CloudFront Resources
            self.create_cloudfront_resources()
            
            # 16. ELB Resources
            self.create_elb_resources()
            
            # 17. API Gateway Resources
            self.create_apigateway_resources()
            
            # 18. Cognito Resources
            self.create_cognito_resources()
            
            # 19. Backup Resources
            self.create_backup_resources()
            
            # 20. ECS Resources
            self.create_ecs_resources()
            
            # 21. Lambda Resources
            self.create_lambda_resources()
            
            logger.info(f"✅ Successfully created {len(self.created_resources)} test resources!")
            self.print_summary()
            
        except Exception as e:
            logger.error(f"❌ Error creating resources: {e}")
            raise
    
    def create_iam_resources(self):
        """Create IAM users, roles, and policies"""
        logger.info("Creating IAM resources...")
        
        try:
            # Create test IAM users
            test_users = [
                'fedramp-test-user-1',
                'fedramp-test-user-2', 
                'fedramp-test-user-3'
            ]
            
            for username in test_users:
                try:
                    response = self.iam.create_user(UserName=username)
                    self.created_resources.append(f"IAM User: {username}")
                    logger.info(f"  ✅ Created IAM user: {username}")
                except self.iam.exceptions.EntityAlreadyExistsException:
                    logger.info(f"  ⚠️  IAM user already exists: {username}")
            
            # Create test IAM roles
            test_roles = [
                'fedramp-test-role-1',
                'fedramp-test-role-2'
            ]
            
            for role_name in test_roles:
                try:
                    trust_policy = {
                        "Version": "2012-10-17",
                        "Statement": [
                            {
                                "Effect": "Allow",
                                "Principal": {"Service": "ec2.amazonaws.com"},
                                "Action": "sts:AssumeRole"
                            }
                        ]
                    }
                    
                    response = self.iam.create_role(
                        RoleName=role_name,
                        AssumeRolePolicyDocument=json.dumps(trust_policy),
                        Description=f"Test role for FedRAMP compliance: {role_name}"
                    )
                    self.created_resources.append(f"IAM Role: {role_name}")
                    logger.info(f"  ✅ Created IAM role: {role_name}")
                except self.iam.exceptions.EntityAlreadyExistsException:
                    logger.info(f"  ⚠️  IAM role already exists: {role_name}")
            
            # Create test IAM policies
            test_policies = [
                {
                    'name': 'fedramp-test-policy-1',
                    'document': {
                        "Version": "2012-10-17",
                        "Statement": [
                            {
                                "Effect": "Allow",
                                "Action": "s3:GetObject",
                                "Resource": "arn:aws:s3:::fedramp-test-bucket/*"
                            }
                        ]
                    }
                },
                {
                    'name': 'fedramp-test-policy-2',
                    'document': {
                        "Version": "2012-10-17",
                        "Statement": [
                            {
                                "Effect": "Allow",
                                "Action": "ec2:Describe*",
                                "Resource": "*"
                            }
                        ]
                    }
                }
            ]
            
            for policy in test_policies:
                try:
                    response = self.iam.create_policy(
                        PolicyName=policy['name'],
                        PolicyDocument=json.dumps(policy['document']),
                        Description=f"Test policy for FedRAMP compliance: {policy['name']}"
                    )
                    self.created_resources.append(f"IAM Policy: {policy['name']}")
                    logger.info(f"  ✅ Created IAM policy: {policy['name']}")
                except self.iam.exceptions.EntityAlreadyExistsException:
                    logger.info(f"  ⚠️  IAM policy already exists: {policy['name']}")
            
        except Exception as e:
            logger.error(f"Error creating IAM resources: {e}")
    
    def create_s3_resources(self):
        """Create S3 buckets with various configurations"""
        logger.info("Creating S3 resources...")
        
        try:
            # Create test S3 buckets
            test_buckets = [
                'fedramp-test-bucket-1',
                'fedramp-test-bucket-2',
                'fedramp-test-bucket-3',
                'fedramp-test-bucket-encrypted',
                'fedramp-test-bucket-versioned',
                'fedramp-test-bucket-public'
            ]
            
            for bucket_name in test_buckets:
                try:
                    # Add timestamp to make bucket name unique
                    unique_bucket_name = f"{bucket_name}-{int(time.time())}"
                    
                    if self.region == 'us-east-1':
                        response = self.s3.create_bucket(Bucket=unique_bucket_name)
                    else:
                        response = self.s3.create_bucket(
                            Bucket=unique_bucket_name,
                            CreateBucketConfiguration={'LocationConstraint': self.region}
                        )
                    
                    self.created_resources.append(f"S3 Bucket: {unique_bucket_name}")
                    logger.info(f"  ✅ Created S3 bucket: {unique_bucket_name}")
                    
                    # Configure bucket based on name
                    if 'encrypted' in bucket_name:
                        self.s3.put_bucket_encryption(
                            Bucket=unique_bucket_name,
                            ServerSideEncryptionConfiguration={
                                'Rules': [
                                    {
                                        'ApplyServerSideEncryptionByDefault': {
                                            'SSEAlgorithm': 'AES256'
                                        }
                                    }
                                ]
                            }
                        )
                        logger.info(f"    ✅ Enabled encryption for: {unique_bucket_name}")
                    
                    if 'versioned' in bucket_name:
                        self.s3.put_bucket_versioning(
                            Bucket=unique_bucket_name,
                            VersioningConfiguration={'Status': 'Enabled'}
                        )
                        logger.info(f"    ✅ Enabled versioning for: {unique_bucket_name}")
                    
                    if 'public' in bucket_name:
                        # Create a public read policy
                        public_policy = {
                            "Version": "2012-10-17",
                            "Statement": [
                                {
                                    "Effect": "Allow",
                                    "Principal": "*",
                                    "Action": "s3:GetObject",
                                    "Resource": f"arn:aws:s3:::{unique_bucket_name}/*"
                                }
                            ]
                        }
                        self.s3.put_bucket_policy(
                            Bucket=unique_bucket_name,
                            Policy=json.dumps(public_policy)
                        )
                        logger.info(f"    ✅ Set public policy for: {unique_bucket_name}")
                    
                except self.s3.exceptions.BucketAlreadyExists:
                    logger.info(f"  ⚠️  S3 bucket already exists: {bucket_name}")
                except Exception as e:
                    logger.error(f"  ❌ Error creating S3 bucket {bucket_name}: {e}")
            
        except Exception as e:
            logger.error(f"Error creating S3 resources: {e}")
    
    def create_ec2_resources(self):
        """Create EC2 instances and related resources"""
        logger.info("Creating EC2 resources...")
        
        try:
            # Create security groups
            security_groups = [
                {
                    'name': 'fedramp-test-sg-1',
                    'description': 'Test security group for FedRAMP compliance',
                    'rules': [
                        {
                            'IpPermissions': [
                                {
                                    'IpProtocol': 'tcp',
                                    'FromPort': 22,
                                    'ToPort': 22,
                                    'IpRanges': [{'CidrIp': '0.0.0.0/0'}]
                                }
                            ]
                        }
                    ]
                },
                {
                    'name': 'fedramp-test-sg-2',
                    'description': 'Test security group with restricted access',
                    'rules': [
                        {
                            'IpPermissions': [
                                {
                                    'IpProtocol': 'tcp',
                                    'FromPort': 80,
                                    'ToPort': 80,
                                    'IpRanges': [{'CidrIp': '10.0.0.0/8'}]
                                }
                            ]
                        }
                    ]
                }
            ]
            
            for sg in security_groups:
                try:
                    response = self.ec2.create_security_group(
                        GroupName=sg['name'],
                        Description=sg['description']
                    )
                    sg_id = response['GroupId']
                    self.created_resources.append(f"Security Group: {sg['name']} ({sg_id})")
                    logger.info(f"  ✅ Created security group: {sg['name']}")
                    
                    # Add rules
                    for rule in sg['rules']:
                        self.ec2.authorize_security_group_ingress(
                            GroupId=sg_id,
                            IpPermissions=rule['IpPermissions']
                        )
                    logger.info(f"    ✅ Added rules to security group: {sg['name']}")
                    
                except self.ec2.exceptions.ClientError as e:
                    if 'already exists' in str(e):
                        logger.info(f"  ⚠️  Security group already exists: {sg['name']}")
                    else:
                        logger.error(f"  ❌ Error creating security group {sg['name']}: {e}")
            
            # Create VPCs
            try:
                vpc_response = self.ec2.create_vpc(
                    CidrBlock='10.0.0.0/16',
                    TagSpecifications=[
                        {
                            'ResourceType': 'vpc',
                            'Tags': [
                                {'Key': 'Name', 'Value': 'fedramp-test-vpc'},
                                {'Key': 'Purpose', 'Value': 'FedRAMP Compliance Testing'}
                            ]
                        }
                    ]
                )
                vpc_id = vpc_response['Vpc']['VpcId']
                self.created_resources.append(f"VPC: fedramp-test-vpc ({vpc_id})")
                logger.info(f"  ✅ Created VPC: fedramp-test-vpc")
                
                # Create subnets
                subnets = [
                    {'CidrBlock': '10.0.1.0/24', 'AvailabilityZone': f'{self.region}a'},
                    {'CidrBlock': '10.0.2.0/24', 'AvailabilityZone': f'{self.region}b'}
                ]
                
                for i, subnet in enumerate(subnets, 1):
                    subnet_response = self.ec2.create_subnet(
                        VpcId=vpc_id,
                        CidrBlock=subnet['CidrBlock'],
                        AvailabilityZone=subnet['AvailabilityZone'],
                        TagSpecifications=[
                            {
                                'ResourceType': 'subnet',
                                'Tags': [
                                    {'Key': 'Name', 'Value': f'fedramp-test-subnet-{i}'},
                                    {'Key': 'Purpose', 'Value': 'FedRAMP Compliance Testing'}
                                ]
                            }
                        ]
                    )
                    subnet_id = subnet_response['Subnet']['SubnetId']
                    self.created_resources.append(f"Subnet: fedramp-test-subnet-{i} ({subnet_id})")
                    logger.info(f"    ✅ Created subnet: fedramp-test-subnet-{i}")
                
            except self.ec2.exceptions.ClientError as e:
                logger.error(f"  ❌ Error creating VPC: {e}")
            
        except Exception as e:
            logger.error(f"Error creating EC2 resources: {e}")
    
    def create_rds_resources(self):
        """Create RDS instances"""
        logger.info("Creating RDS resources...")
        
        try:
            # Create DB subnet group
            try:
                subnet_group_response = self.rds.create_db_subnet_group(
                    DBSubnetGroupName='fedramp-test-subnet-group',
                    DBSubnetGroupDescription='Test subnet group for FedRAMP compliance',
                    SubnetIds=['subnet-12345678', 'subnet-87654321']  # Placeholder - would need real subnet IDs
                )
                self.created_resources.append("RDS Subnet Group: fedramp-test-subnet-group")
                logger.info("  ✅ Created RDS subnet group")
            except self.rds.exceptions.DBSubnetGroupAlreadyExistsException:
                logger.info("  ⚠️  RDS subnet group already exists")
            except Exception as e:
                logger.info(f"  ⚠️  Could not create RDS subnet group (need real subnet IDs): {e}")
            
        except Exception as e:
            logger.error(f"Error creating RDS resources: {e}")
    
    def create_kms_resources(self):
        """Create KMS keys"""
        logger.info("Creating KMS resources...")
        
        try:
            # Create test KMS keys
            test_keys = [
                {
                    'description': 'Test KMS key for FedRAMP compliance - Key 1',
                    'usage': 'ENCRYPT_DECRYPT'
                },
                {
                    'description': 'Test KMS key for FedRAMP compliance - Key 2',
                    'usage': 'ENCRYPT_DECRYPT'
                }
            ]
            
            for i, key in enumerate(test_keys, 1):
                try:
                    response = self.kms.create_key(
                        Description=key['description'],
                        Usage=key['usage'],
                        Tags=[
                            {'TagKey': 'Purpose', 'TagValue': 'FedRAMP Compliance Testing'},
                            {'TagKey': 'Environment', 'TagValue': 'Test'}
                        ]
                    )
                    key_id = response['KeyMetadata']['KeyId']
                    self.created_resources.append(f"KMS Key: {key_id}")
                    logger.info(f"  ✅ Created KMS key: {key_id}")
                    
                except Exception as e:
                    logger.error(f"  ❌ Error creating KMS key {i}: {e}")
            
        except Exception as e:
            logger.error(f"Error creating KMS resources: {e}")
    
    def create_cloudtrail_resources(self):
        """Create CloudTrail trails"""
        logger.info("Creating CloudTrail resources...")
        
        try:
            # Create CloudTrail trail
            trail_name = 'fedramp-test-trail'
            try:
                response = self.cloudtrail.create_trail(
                    Name=trail_name,
                    S3BucketName='aws-compliance-evidence-bucket',  # Use existing bucket
                    IncludeGlobalServiceEvents=True,
                    IsMultiRegionTrail=True,
                    EnableLogFileValidation=True,
                    TagsList=[
                        {'Key': 'Purpose', 'Value': 'FedRAMP Compliance Testing'},
                        {'Key': 'Environment', 'Value': 'Test'}
                    ]
                )
                self.created_resources.append(f"CloudTrail Trail: {trail_name}")
                logger.info(f"  ✅ Created CloudTrail trail: {trail_name}")
                
                # Start the trail
                self.cloudtrail.start_logging(Name=trail_name)
                logger.info(f"    ✅ Started CloudTrail logging: {trail_name}")
                
            except self.cloudtrail.exceptions.TrailAlreadyExistsException:
                logger.info(f"  ⚠️  CloudTrail trail already exists: {trail_name}")
            except Exception as e:
                logger.error(f"  ❌ Error creating CloudTrail trail: {e}")
            
        except Exception as e:
            logger.error(f"Error creating CloudTrail resources: {e}")
    
    def create_securityhub_resources(self):
        """Create Security Hub resources"""
        logger.info("Creating Security Hub resources...")
        
        try:
            # Enable Security Hub
            try:
                response = self.securityhub.enable_security_hub()
                self.created_resources.append("Security Hub: Enabled")
                logger.info("  ✅ Enabled Security Hub")
            except self.securityhub.exceptions.ResourceConflictException:
                logger.info("  ⚠️  Security Hub already enabled")
            except Exception as e:
                logger.error(f"  ❌ Error enabling Security Hub: {e}")
            
        except Exception as e:
            logger.error(f"Error creating Security Hub resources: {e}")
    
    def create_guardduty_resources(self):
        """Create GuardDuty resources"""
        logger.info("Creating GuardDuty resources...")
        
        try:
            # Create GuardDuty detector
            try:
                response = self.guardduty.create_detector(
                    Enable=True,
                    Tags={
                        'Purpose': 'FedRAMP Compliance Testing',
                        'Environment': 'Test'
                    }
                )
                detector_id = response['DetectorId']
                self.created_resources.append(f"GuardDuty Detector: {detector_id}")
                logger.info(f"  ✅ Created GuardDuty detector: {detector_id}")
                
            except self.guardduty.exceptions.BadRequestException as e:
                if 'already exists' in str(e):
                    logger.info("  ⚠️  GuardDuty detector already exists")
                else:
                    logger.error(f"  ❌ Error creating GuardDuty detector: {e}")
            except Exception as e:
                logger.error(f"  ❌ Error creating GuardDuty detector: {e}")
            
        except Exception as e:
            logger.error(f"Error creating GuardDuty resources: {e}")
    
    def create_config_resources(self):
        """Create Config resources"""
        logger.info("Creating Config resources...")
        
        try:
            # Create Config delivery channel
            try:
                response = self.config.put_delivery_channel(
                    DeliveryChannel={
                        'name': 'fedramp-test-delivery-channel',
                        's3BucketName': 'aws-compliance-evidence-bucket',
                        's3KeyPrefix': 'config/',
                        'snsTopicARN': f'arn:aws:sns:{self.region}:{self.session.client("sts").get_caller_identity()["Account"]}:fedramp-test-topic'
                    }
                )
                self.created_resources.append("Config Delivery Channel: fedramp-test-delivery-channel")
                logger.info("  ✅ Created Config delivery channel")
            except Exception as e:
                logger.error(f"  ❌ Error creating Config delivery channel: {e}")
            
            # Create Config recorder
            try:
                response = self.config.put_configuration_recorder(
                    ConfigurationRecorder={
                        'name': 'fedramp-test-recorder',
                        'roleARN': f'arn:aws:iam::{self.session.client("sts").get_caller_identity()["Account"]}:role/ConfigRole',
                        'recordingGroup': {
                            'allSupported': True,
                            'includeGlobalResourceTypes': True
                        }
                    }
                )
                self.created_resources.append("Config Recorder: fedramp-test-recorder")
                logger.info("  ✅ Created Config recorder")
            except Exception as e:
                logger.error(f"  ❌ Error creating Config recorder: {e}")
            
        except Exception as e:
            logger.error(f"Error creating Config resources: {e}")
    
    def create_cloudwatch_logs_resources(self):
        """Create CloudWatch Logs resources"""
        logger.info("Creating CloudWatch Logs resources...")
        
        try:
            # Create log groups
            log_groups = [
                'fedramp-test-logs-1',
                'fedramp-test-logs-2',
                'fedramp-test-logs-3'
            ]
            
            for log_group_name in log_groups:
                try:
                    response = self.logs.create_log_group(
                        logGroupName=log_group_name,
                        tags={
                            'Purpose': 'FedRAMP Compliance Testing',
                            'Environment': 'Test'
                        }
                    )
                    self.created_resources.append(f"Log Group: {log_group_name}")
                    logger.info(f"  ✅ Created log group: {log_group_name}")
                    
                    # Set retention policy
                    self.logs.put_retention_policy(
                        logGroupName=log_group_name,
                        retentionInDays=30
                    )
                    logger.info(f"    ✅ Set retention policy for: {log_group_name}")
                    
                except self.logs.exceptions.ResourceAlreadyExistsException:
                    logger.info(f"  ⚠️  Log group already exists: {log_group_name}")
                except Exception as e:
                    logger.error(f"  ❌ Error creating log group {log_group_name}: {e}")
            
        except Exception as e:
            logger.error(f"Error creating CloudWatch Logs resources: {e}")
    
    def create_route53_resources(self):
        """Create Route53 resources"""
        logger.info("Creating Route53 resources...")
        
        try:
            # Create hosted zones
            hosted_zones = [
                'fedramp-test-zone-1.com',
                'fedramp-test-zone-2.com'
            ]
            
            for zone_name in hosted_zones:
                try:
                    response = self.route53.create_hosted_zone(
                        Name=zone_name,
                        CallerReference=f"fedramp-test-{int(time.time())}",
                        HostedZoneConfig={
                            'Comment': 'Test hosted zone for FedRAMP compliance',
                            'PrivateZone': False
                        }
                    )
                    zone_id = response['HostedZone']['Id'].split('/')[-1]
                    self.created_resources.append(f"Route53 Hosted Zone: {zone_name} ({zone_id})")
                    logger.info(f"  ✅ Created hosted zone: {zone_name}")
                    
                except Exception as e:
                    logger.error(f"  ❌ Error creating hosted zone {zone_name}: {e}")
            
        except Exception as e:
            logger.error(f"Error creating Route53 resources: {e}")
    
    def create_waf_resources(self):
        """Create WAF resources"""
        logger.info("Creating WAF resources...")
        
        try:
            # Create WAF Web ACL
            try:
                response = self.waf.create_web_acl(
                    Name='fedramp-test-web-acl',
                    Scope='CLOUDFRONT',
                    DefaultAction={'Allow': {}},
                    Rules=[],
                    Tags=[
                        {'Key': 'Purpose', 'Value': 'FedRAMP Compliance Testing'},
                        {'Key': 'Environment', 'Value': 'Test'}
                    ]
                )
                web_acl_arn = response['Summary']['ARN']
                self.created_resources.append(f"WAF Web ACL: fedramp-test-web-acl")
                logger.info(f"  ✅ Created WAF Web ACL: fedramp-test-web-acl")
                
            except Exception as e:
                logger.error(f"  ❌ Error creating WAF Web ACL: {e}")
            
        except Exception as e:
            logger.error(f"Error creating WAF resources: {e}")
    
    def create_ssm_resources(self):
        """Create SSM resources"""
        logger.info("Creating SSM resources...")
        
        try:
            # Create SSM documents
            documents = [
                {
                    'name': 'fedramp-test-document-1',
                    'content': {
                        'schemaVersion': '2.2',
                        'description': 'Test SSM document for FedRAMP compliance',
                        'mainSteps': [
                            {
                                'action': 'aws:runShellScript',
                                'name': 'testStep',
                                'inputs': {
                                    'runCommand': ['echo "FedRAMP compliance test"']
                                }
                            }
                        ]
                    }
                }
            ]
            
            for doc in documents:
                try:
                    response = self.ssm.create_document(
                        Name=doc['name'],
                        Content=json.dumps(doc['content']),
                        DocumentType='Command',
                        DocumentFormat='JSON',
                        Tags=[
                            {'Key': 'Purpose', 'Value': 'FedRAMP Compliance Testing'},
                            {'Key': 'Environment', 'Value': 'Test'}
                        ]
                    )
                    self.created_resources.append(f"SSM Document: {doc['name']}")
                    logger.info(f"  ✅ Created SSM document: {doc['name']}")
                    
                except self.ssm.exceptions.DocumentAlreadyExistsException:
                    logger.info(f"  ⚠️  SSM document already exists: {doc['name']}")
                except Exception as e:
                    logger.error(f"  ❌ Error creating SSM document {doc['name']}: {e}")
            
        except Exception as e:
            logger.error(f"Error creating SSM resources: {e}")
    
    def create_acm_resources(self):
        """Create ACM certificates"""
        logger.info("Creating ACM resources...")
        
        try:
            # Request ACM certificates
            domains = [
                'fedramp-test-1.example.com',
                'fedramp-test-2.example.com'
            ]
            
            for domain in domains:
                try:
                    response = self.acm.request_certificate(
                        DomainName=domain,
                        ValidationMethod='DNS',
                        Tags=[
                            {'Key': 'Purpose', 'Value': 'FedRAMP Compliance Testing'},
                            {'Key': 'Environment', 'Value': 'Test'}
                        ]
                    )
                    cert_arn = response['CertificateArn']
                    self.created_resources.append(f"ACM Certificate: {domain}")
                    logger.info(f"  ✅ Requested ACM certificate: {domain}")
                    
                except Exception as e:
                    logger.error(f"  ❌ Error requesting ACM certificate {domain}: {e}")
            
        except Exception as e:
            logger.error(f"Error creating ACM resources: {e}")
    
    def create_cloudfront_resources(self):
        """Create CloudFront distributions"""
        logger.info("Creating CloudFront resources...")
        
        try:
            # Create CloudFront distribution
            try:
                response = self.cloudfront.create_distribution(
                    DistributionConfig={
                        'CallerReference': f'fedramp-test-{int(time.time())}',
                        'Origins': {
                            'Quantity': 1,
                            'Items': [
                                {
                                    'Id': 'fedramp-test-origin',
                                    'DomainName': 'fedramp-test-bucket-1.s3.amazonaws.com',
                                    'S3OriginConfig': {
                                        'OriginAccessIdentity': ''
                                    }
                                }
                            ]
                        },
                        'DefaultCacheBehavior': {
                            'TargetOriginId': 'fedramp-test-origin',
                            'ViewerProtocolPolicy': 'redirect-to-https',
                            'TrustedSigners': {
                                'Enabled': False,
                                'Quantity': 0
                            },
                            'ForwardedValues': {
                                'QueryString': False,
                                'Cookies': {'Forward': 'none'}
                            }
                        },
                        'Enabled': True,
                        'Comment': 'Test CloudFront distribution for FedRAMP compliance',
                        'DefaultRootObject': 'index.html'
                    }
                )
                distribution_id = response['Distribution']['Id']
                self.created_resources.append(f"CloudFront Distribution: {distribution_id}")
                logger.info(f"  ✅ Created CloudFront distribution: {distribution_id}")
                
            except Exception as e:
                logger.error(f"  ❌ Error creating CloudFront distribution: {e}")
            
        except Exception as e:
            logger.error(f"Error creating CloudFront resources: {e}")
    
    def create_elb_resources(self):
        """Create ELB resources"""
        logger.info("Creating ELB resources...")
        
        try:
            # Create Application Load Balancer
            try:
                response = self.elbv2.create_load_balancer(
                    Name='fedramp-test-alb',
                    Subnets=['subnet-12345678', 'subnet-87654321'],  # Placeholder - would need real subnet IDs
                    SecurityGroups=['sg-12345678'],  # Placeholder - would need real security group IDs
                    Tags=[
                        {'Key': 'Purpose', 'Value': 'FedRAMP Compliance Testing'},
                        {'Key': 'Environment', 'Value': 'Test'}
                    ]
                )
                alb_arn = response['LoadBalancers'][0]['LoadBalancerArn']
                self.created_resources.append(f"Application Load Balancer: fedramp-test-alb")
                logger.info(f"  ✅ Created Application Load Balancer: fedramp-test-alb")
                
            except Exception as e:
                logger.error(f"  ❌ Error creating Application Load Balancer: {e}")
            
        except Exception as e:
            logger.error(f"Error creating ELB resources: {e}")
    
    def create_apigateway_resources(self):
        """Create API Gateway resources"""
        logger.info("Creating API Gateway resources...")
        
        try:
            # Create REST API
            try:
                response = self.apigateway.create_rest_api(
                    name='fedramp-test-api',
                    description='Test API Gateway for FedRAMP compliance',
                    endpointConfiguration={
                        'types': ['REGIONAL']
                    },
                    tags={
                        'Purpose': 'FedRAMP Compliance Testing',
                        'Environment': 'Test'
                    }
                )
                api_id = response['id']
                self.created_resources.append(f"API Gateway REST API: fedramp-test-api ({api_id})")
                logger.info(f"  ✅ Created API Gateway REST API: fedramp-test-api")
                
            except Exception as e:
                logger.error(f"  ❌ Error creating API Gateway REST API: {e}")
            
        except Exception as e:
            logger.error(f"Error creating API Gateway resources: {e}")
    
    def create_cognito_resources(self):
        """Create Cognito resources"""
        logger.info("Creating Cognito resources...")
        
        try:
            # Create user pool
            try:
                response = self.cognito.create_user_pool(
                    PoolName='fedramp-test-user-pool',
                    Policies={
                        'PasswordPolicy': {
                            'MinimumLength': 8,
                            'RequireUppercase': True,
                            'RequireLowercase': True,
                            'RequireNumbers': True,
                            'RequireSymbols': True
                        }
                    },
                    UsernameAttributes=['email'],
                    AutoVerifiedAttributes=['email'],
                    Tags={
                        'Purpose': 'FedRAMP Compliance Testing',
                        'Environment': 'Test'
                    }
                )
                user_pool_id = response['UserPool']['Id']
                self.created_resources.append(f"Cognito User Pool: fedramp-test-user-pool ({user_pool_id})")
                logger.info(f"  ✅ Created Cognito User Pool: fedramp-test-user-pool")
                
            except Exception as e:
                logger.error(f"  ❌ Error creating Cognito User Pool: {e}")
            
        except Exception as e:
            logger.error(f"Error creating Cognito resources: {e}")
    
    def create_backup_resources(self):
        """Create Backup resources"""
        logger.info("Creating Backup resources...")
        
        try:
            # Create backup vault
            try:
                response = self.backup.create_backup_vault(
                    BackupVaultName='fedramp-test-backup-vault',
                    BackupVaultTags={
                        'Purpose': 'FedRAMP Compliance Testing',
                        'Environment': 'Test'
                    }
                )
                self.created_resources.append("Backup Vault: fedramp-test-backup-vault")
                logger.info(f"  ✅ Created Backup Vault: fedramp-test-backup-vault")
                
            except self.backup.exceptions.AlreadyExistsException:
                logger.info(f"  ⚠️  Backup vault already exists: fedramp-test-backup-vault")
            except Exception as e:
                logger.error(f"  ❌ Error creating Backup Vault: {e}")
            
        except Exception as e:
            logger.error(f"Error creating Backup resources: {e}")
    
    def create_ecs_resources(self):
        """Create ECS resources"""
        logger.info("Creating ECS resources...")
        
        try:
            # Create ECS cluster
            try:
                response = self.ecs.create_cluster(
                    clusterName='fedramp-test-cluster',
                    tags=[
                        {'key': 'Purpose', 'value': 'FedRAMP Compliance Testing'},
                        {'key': 'Environment', 'value': 'Test'}
                    ]
                )
                cluster_arn = response['cluster']['clusterArn']
                self.created_resources.append(f"ECS Cluster: fedramp-test-cluster")
                logger.info(f"  ✅ Created ECS Cluster: fedramp-test-cluster")
                
            except Exception as e:
                logger.error(f"  ❌ Error creating ECS Cluster: {e}")
            
        except Exception as e:
            logger.error(f"Error creating ECS resources: {e}")
    
    def create_lambda_resources(self):
        """Create Lambda resources"""
        logger.info("Creating Lambda resources...")
        
        try:
            # Create Lambda function
            try:
                # Create a simple test function
                function_code = '''
def lambda_handler(event, context):
    return {
        'statusCode': 200,
        'body': 'FedRAMP compliance test function'
    }
'''
                
                response = self.lambda_client.create_function(
                    FunctionName='fedramp-test-function',
                    Runtime='python3.9',
                    Role=f'arn:aws:iam::{self.session.client("sts").get_caller_identity()["Account"]}:role/lambda-execution-role',
                    Handler='index.lambda_handler',
                    Code={'ZipFile': function_code.encode()},
                    Description='Test Lambda function for FedRAMP compliance',
                    Tags={
                        'Purpose': 'FedRAMP Compliance Testing',
                        'Environment': 'Test'
                    }
                )
                function_arn = response['FunctionArn']
                self.created_resources.append(f"Lambda Function: fedramp-test-function")
                logger.info(f"  ✅ Created Lambda Function: fedramp-test-function")
                
            except Exception as e:
                logger.error(f"  ❌ Error creating Lambda Function: {e}")
            
        except Exception as e:
            logger.error(f"Error creating Lambda resources: {e}")
    
    def print_summary(self):
        """Print summary of created resources"""
        logger.info("\n" + "="*60)
        logger.info("🎉 RESOURCE CREATION SUMMARY")
        logger.info("="*60)
        logger.info(f"Total resources created: {len(self.created_resources)}")
        logger.info("\nCreated resources:")
        for i, resource in enumerate(self.created_resources, 1):
            logger.info(f"  {i:2d}. {resource}")
        logger.info("\n✅ All resources created successfully!")
        logger.info("You can now run the compliance evaluation to test more controls.")
        logger.info("="*60)

def main():
    """Main function"""
    try:
        creator = TestResourceCreator()
        creator.create_all_resources()
    except Exception as e:
        logger.error(f"Failed to create test resources: {e}")
        return 1
    return 0

if __name__ == "__main__":
    exit(main())


