#!/usr/bin/env python3
"""
Create missing AWS resources needed for FedRAMP compliance controls
"""

import boto3
import json
import time
from datetime import datetime, timezone

class MissingResourceCreator:
    def __init__(self):
        self.session = boto3.Session()
        self.iam = self.session.client('iam')
        self.s3 = self.session.client('s3')
        self.ec2 = self.session.client('ec2')
        self.dynamodb = self.session.client('dynamodb')
        self.efs = self.session.client('efs')
        self.elasticsearch = self.session.client('es')
        self.fsx = self.session.client('fsx')
        self.sagemaker = self.session.client('sagemaker')
        self.sns = self.session.client('sns')
        self.cloudwatch = self.session.client('cloudwatch')
        self.logs = self.session.client('logs')
        self.ssm = self.session.client('ssm')
        self.organizations = self.session.client('organizations')
        self.lambda_client = self.session.client('lambda')
        
    def create_iam_roles(self):
        """Create IAM roles for various services"""
        print("Creating IAM roles...")
        
        roles_to_create = [
            {
                'name': 'fedramp-test-lambda-role',
                'policy': {
                    "Version": "2012-10-17",
                    "Statement": [
                        {
                            "Effect": "Allow",
                            "Principal": {"Service": "lambda.amazonaws.com"},
                            "Action": "sts:AssumeRole"
                        }
                    ]
                }
            },
            {
                'name': 'fedramp-test-ecs-role',
                'policy': {
                    "Version": "2012-10-17",
                    "Statement": [
                        {
                            "Effect": "Allow",
                            "Principal": {"Service": "ecs-tasks.amazonaws.com"},
                            "Action": "sts:AssumeRole"
                        }
                    ]
                }
            },
            {
                'name': 'fedramp-test-sagemaker-role',
                'policy': {
                    "Version": "2012-10-17",
                    "Statement": [
                        {
                            "Effect": "Allow",
                            "Principal": {"Service": "sagemaker.amazonaws.com"},
                            "Action": "sts:AssumeRole"
                        }
                    ]
                }
            }
        ]
        
        for role_info in roles_to_create:
            try:
                self.iam.create_role(
                    RoleName=role_info['name'],
                    AssumeRolePolicyDocument=json.dumps(role_info['policy'])
                )
                print(f"  ✅ Created IAM role: {role_info['name']}")
            except self.iam.exceptions.EntityAlreadyExistsException:
                print(f"  ⚠️  IAM role {role_info['name']} already exists")
            except Exception as e:
                print(f"  ❌ Error creating IAM role {role_info['name']}: {e}")
    
    def create_dynamodb_tables(self):
        """Create DynamoDB tables"""
        print("Creating DynamoDB tables...")
        
        tables_to_create = [
            {
                'name': 'fedramp-test-table-1',
                'key_schema': [
                    {'AttributeName': 'id', 'KeyType': 'HASH'}
                ],
                'attribute_definitions': [
                    {'AttributeName': 'id', 'AttributeType': 'S'}
                ],
                'billing_mode': 'PAY_PER_REQUEST'
            },
            {
                'name': 'fedramp-test-table-2',
                'key_schema': [
                    {'AttributeName': 'id', 'KeyType': 'HASH'}
                ],
                'attribute_definitions': [
                    {'AttributeName': 'id', 'AttributeType': 'S'}
                ],
                'billing_mode': 'PAY_PER_REQUEST'
            }
        ]
        
        for table_info in tables_to_create:
            try:
                self.dynamodb.create_table(
                    TableName=table_info['name'],
                    KeySchema=table_info['key_schema'],
                    AttributeDefinitions=table_info['attribute_definitions'],
                    BillingMode=table_info['billing_mode']
                )
                print(f"  ✅ Created DynamoDB table: {table_info['name']}")
            except self.dynamodb.exceptions.ResourceInUseException:
                print(f"  ⚠️  DynamoDB table {table_info['name']} already exists")
            except Exception as e:
                print(f"  ❌ Error creating DynamoDB table {table_info['name']}: {e}")
    
    def create_efs_file_systems(self):
        """Create EFS file systems"""
        print("Creating EFS file systems...")
        
        try:
            # Get VPC and subnet info
            vpcs = self.ec2.describe_vpcs()
            if vpcs['Vpcs']:
                vpc_id = vpcs['Vpcs'][0]['VpcId']
                subnets = self.ec2.describe_subnets(Filters=[{'Name': 'vpc-id', 'Values': [vpc_id]}])
                if subnets['Subnets']:
                    subnet_id = subnets['Subnets'][0]['SubnetId']
                    
                    # Create security group for EFS
                    try:
                        sg_response = self.ec2.create_security_group(
                            GroupName='fedramp-efs-sg',
                            Description='Security group for EFS',
                            VpcId=vpc_id
                        )
                        security_group_id = sg_response['GroupId']
                        
                        # Add NFS rule
                        self.ec2.authorize_security_group_ingress(
                            GroupId=security_group_id,
                            IpPermissions=[{
                                'IpProtocol': 'tcp',
                                'FromPort': 2049,
                                'ToPort': 2049,
                                'UserIdGroupPairs': [{'GroupId': security_group_id}]
                            }]
                        )
                        
                        # Create EFS file system
                        efs_response = self.efs.create_file_system(
                            CreationToken=f'fedramp-test-efs-{int(time.time())}',
                            PerformanceMode='generalPurpose',
                            Encrypted=True
                        )
                        print(f"  ✅ Created EFS file system: {efs_response['FileSystemId']}")
                        
                        # Create mount target
                        self.efs.create_mount_target(
                            FileSystemId=efs_response['FileSystemId'],
                            SubnetId=subnet_id,
                            SecurityGroups=[security_group_id]
                        )
                        print(f"  ✅ Created EFS mount target")
                        
                    except Exception as e:
                        print(f"  ❌ Error creating EFS: {e}")
                else:
                    print("  ⚠️  No subnets found for EFS")
            else:
                print("  ⚠️  No VPCs found for EFS")
        except Exception as e:
            print(f"  ❌ Error creating EFS: {e}")
    
    def create_sns_topics(self):
        """Create SNS topics"""
        print("Creating SNS topics...")
        
        topics_to_create = [
            'fedramp-test-topic-1',
            'fedramp-test-topic-2'
        ]
        
        for topic_name in topics_to_create:
            try:
                response = self.sns.create_topic(Name=topic_name)
                print(f"  ✅ Created SNS topic: {topic_name}")
            except Exception as e:
                print(f"  ❌ Error creating SNS topic {topic_name}: {e}")
    
    def create_cloudwatch_alarms(self):
        """Create CloudWatch alarms"""
        print("Creating CloudWatch alarms...")
        
        alarms_to_create = [
            {
                'name': 'fedramp-test-cpu-alarm',
                'metric': 'CPUUtilization',
                'namespace': 'AWS/EC2',
                'threshold': 80
            },
            {
                'name': 'fedramp-test-memory-alarm',
                'metric': 'MemoryUtilization',
                'namespace': 'AWS/EC2',
                'threshold': 90
            }
        ]
        
        for alarm_info in alarms_to_create:
            try:
                self.cloudwatch.put_metric_alarm(
                    AlarmName=alarm_info['name'],
                    ComparisonOperator='GreaterThanThreshold',
                    EvaluationPeriods=2,
                    MetricName=alarm_info['metric'],
                    Namespace=alarm_info['namespace'],
                    Period=300,
                    Statistic='Average',
                    Threshold=alarm_info['threshold'],
                    ActionsEnabled=False
                )
                print(f"  ✅ Created CloudWatch alarm: {alarm_info['name']}")
            except Exception as e:
                print(f"  ❌ Error creating CloudWatch alarm {alarm_info['name']}: {e}")
    
    def create_cloudwatch_log_groups(self):
        """Create CloudWatch log groups"""
        print("Creating CloudWatch log groups...")
        
        log_groups_to_create = [
            'fedramp-test-logs-1',
            'fedramp-test-logs-2',
            'fedramp-test-logs-3'
        ]
        
        for log_group_name in log_groups_to_create:
            try:
                self.logs.create_log_group(
                    logGroupName=log_group_name
                )
                # Set retention policy separately
                self.logs.put_retention_policy(
                    logGroupName=log_group_name,
                    retentionInDays=30
                )
                print(f"  ✅ Created CloudWatch log group: {log_group_name}")
            except self.logs.exceptions.ResourceAlreadyExistsException:
                print(f"  ⚠️  CloudWatch log group {log_group_name} already exists")
            except Exception as e:
                print(f"  ❌ Error creating CloudWatch log group {log_group_name}: {e}")
    
    def create_ssm_documents(self):
        """Create SSM documents"""
        print("Creating SSM documents...")
        
        documents_to_create = [
            {
                'name': 'fedramp-test-document-1',
                'content': {
                    "schemaVersion": "2.2",
                    "description": "Test document for FedRAMP compliance",
                    "mainSteps": [
                        {
                            "action": "aws:runShellScript",
                            "name": "testStep",
                            "inputs": {
                                "runCommand": ["echo 'Test command'"]
                            }
                        }
                    ]
                }
            }
        ]
        
        for doc_info in documents_to_create:
            try:
                self.ssm.create_document(
                    Name=doc_info['name'],
                    DocumentType='Command',
                    DocumentFormat='JSON',
                    Content=json.dumps(doc_info['content'])
                )
                print(f"  ✅ Created SSM document: {doc_info['name']}")
            except self.ssm.exceptions.DocumentAlreadyExists:
                print(f"  ⚠️  SSM document {doc_info['name']} already exists")
            except Exception as e:
                print(f"  ❌ Error creating SSM document {doc_info['name']}: {e}")
    
    def create_lambda_functions(self):
        """Create Lambda functions"""
        print("Creating Lambda functions...")
        
        # Create a simple Lambda function
        lambda_code = '''
def lambda_handler(event, context):
    return {
        'statusCode': 200,
        'body': 'Hello from FedRAMP test Lambda!'
    }
'''
        
        # Create zip file
        import zipfile
        import io
        
        zip_buffer = io.BytesIO()
        with zipfile.ZipFile(zip_buffer, 'w', zipfile.ZIP_DEFLATED) as zip_file:
            zip_file.writestr('lambda_function.py', lambda_code)
        zip_buffer.seek(0)
        
        functions_to_create = [
            {
                'name': 'fedramp-test-lambda-1',
                'role': 'fedramp-test-lambda-role',
                'code': zip_buffer.getvalue()
            }
        ]
        
        for func_info in functions_to_create:
            try:
                self.lambda_client.create_function(
                    FunctionName=func_info['name'],
                    Runtime='python3.9',
                    Role=f'arn:aws:iam::{self.session.client("sts").get_caller_identity()["Account"]}:role/{func_info["role"]}',
                    Handler='lambda_function.lambda_handler',
                    Code={'ZipFile': func_info['code']}
                )
                print(f"  ✅ Created Lambda function: {func_info['name']}")
            except self.lambda_client.exceptions.ResourceConflictException:
                print(f"  ⚠️  Lambda function {func_info['name']} already exists")
            except Exception as e:
                print(f"  ❌ Error creating Lambda function {func_info['name']}: {e}")
    
    def create_all_resources(self):
        """Create all missing resources"""
        print("🚀 Creating missing AWS resources for FedRAMP compliance...")
        print("=" * 60)
        
        self.create_iam_roles()
        self.create_dynamodb_tables()
        self.create_efs_file_systems()
        self.create_sns_topics()
        self.create_cloudwatch_alarms()
        self.create_cloudwatch_log_groups()
        self.create_ssm_documents()
        self.create_lambda_functions()
        
        print("\n✅ Resource creation completed!")
        print("Note: Some resources may take time to become available.")

if __name__ == "__main__":
    creator = MissingResourceCreator()
    creator.create_all_resources()
