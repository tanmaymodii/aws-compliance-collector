# AWS Services Setup Guide for FedRAMP Compliance Testing

## Overview
To test all 252 compliance controls, you need to enable **35 AWS services** and create test resources. This guide provides step-by-step instructions.

## Required AWS Services (35 total)

### Core Services (8)
- **IAM** - Identity and Access Management
- **S3** - Simple Storage Service  
- **EC2** - Elastic Compute Cloud
- **RDS** - Relational Database Service
- **KMS** - Key Management Service
- **CloudTrail** - API Activity Logging
- **CloudWatch** - Monitoring and Logging
- **Logs** - CloudWatch Logs

### Security Services (5)
- **SecurityHub** - Centralized Security Findings
- **GuardDuty** - Threat Detection
- **Inspector** - Vulnerability Assessment
- **WAF** - Web Application Firewall
- **Config** - Resource Configuration Tracking

### Network Services (5)
- **VPC** - Virtual Private Cloud
- **ELBv2** - Application Load Balancer
- **APIGateway** - API Management
- **CloudFront** - Content Delivery Network
- **Route53** - DNS Service

### Compute Services (5)
- **Lambda** - Serverless Functions
- **ECS** - Container Service
- **Elasticsearch** - Search Service
- **SageMaker** - Machine Learning
- **CodeBuild** - Build Service

### Storage Services (3)
- **Backup** - AWS Backup
- **EFS** - Elastic File System
- **FSx** - File System

### Database Services (2)
- **DynamoDB** - NoSQL Database
- **Redshift** - Data Warehouse

### Other Services (7)
- **ACM** - Certificate Manager
- **SNS** - Simple Notification Service
- **SSM** - Systems Manager
- **Organizations** - Multi-Account Management
- **Cognito** - User Authentication
- **DirectConnect** - Dedicated Network Connection
- **CodePipeline** - CI/CD Pipeline

## Setup Instructions

### 1. Enable AWS Services

#### Via AWS Console:
1. Go to each service in the AWS Console
2. Click "Get Started" or "Enable" if not already enabled
3. Follow the setup wizard for each service

#### Via AWS CLI:
```bash
# Enable Security Hub
aws securityhub enable-security-hub --region us-east-1

# Enable GuardDuty
aws guardduty create-detector --enable --region us-east-1

# Enable Config
aws configservice put-configuration-recorder --configuration-recorder name=default,roleARN=arn:aws:iam::ACCOUNT:role/ConfigRole

# Enable Inspector
aws inspector2 enable --region us-east-1
```

### 2. Create Test Resources

#### IAM Resources:
```bash
# Create test users
aws iam create-user --user-name test-user-1
aws iam create-user --user-name test-user-2

# Create test roles
aws iam create-role --role-name test-role-1 --assume-role-policy-document file://trust-policy.json

# Create test groups
aws iam create-group --group-name test-group-1
aws iam create-group --group-name admin-group
```

#### S3 Resources:
```bash
# Create test buckets
aws s3 mb s3://test-compliance-bucket-1
aws s3 mb s3://test-logging-bucket
aws s3 mb s3://test-backup-bucket

# Enable versioning
aws s3api put-bucket-versioning --bucket test-compliance-bucket-1 --versioning-configuration Status=Enabled

# Enable encryption
aws s3api put-bucket-encryption --bucket test-compliance-bucket-1 --server-side-encryption-configuration '{
  "Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}]
}'
```

#### EC2 Resources:
```bash
# Create VPC
aws ec2 create-vpc --cidr-block 10.0.0.0/16

# Create security groups
aws ec2 create-security-group --group-name test-sg-1 --description "Test security group"

# Launch test instances
aws ec2 run-instances --image-id ami-0c02fb55956c7d316 --instance-type t2.micro --count 2
```

#### RDS Resources:
```bash
# Create DB subnet group
aws rds create-db-subnet-group --db-subnet-group-name test-db-subnet-group --db-subnet-group-description "Test DB subnet group" --subnet-ids subnet-12345 subnet-67890

# Create RDS instance
aws rds create-db-instance --db-instance-identifier test-db --db-instance-class db.t3.micro --engine mysql --master-username admin --master-user-password password123 --allocated-storage 20
```

#### KMS Resources:
```bash
# Create KMS keys
aws kms create-key --description "Test compliance key 1"
aws kms create-key --description "Test compliance key 2"
```

#### CloudTrail:
```bash
# Create CloudTrail trail
aws cloudtrail create-trail --name test-compliance-trail --s3-bucket-name test-logging-bucket --include-global-service-events --is-multi-region-trail --enable-log-file-validation
```

### 3. Verify Setup

#### Check Service Status:
```bash
# Check if services are enabled
aws securityhub describe-hub --region us-east-1
aws guardduty list-detectors --region us-east-1
aws configservice describe-configuration-recorders --region us-east-1
```

#### Run Compliance Check:
```bash
# Run the compliance evaluation
cd aws_live
python cli.py evaluate

# Check results
python cli.py status
```

## Cost Considerations

### Free Tier Eligible:
- IAM (free)
- S3 (5GB free)
- EC2 (750 hours/month free)
- RDS (750 hours/month free)
- Lambda (1M requests/month free)
- CloudWatch (10 metrics free)

### Paid Services:
- SecurityHub: ~$0.001 per finding
- GuardDuty: ~$0.001 per event
- Config: ~$0.003 per configuration item
- Inspector: ~$0.15 per scan

### Estimated Monthly Cost:
- **Minimal setup**: $10-20/month
- **Full production setup**: $50-100/month

## Troubleshooting

### Common Issues:

1. **Service not available in region**:
   - Check service availability by region
   - Use us-east-1 for maximum service availability

2. **Insufficient permissions**:
   - Ensure IAM user has necessary permissions
   - Use admin access for initial setup

3. **Resource limits exceeded**:
   - Check service quotas in AWS Console
   - Request limit increases if needed

4. **Dependencies not met**:
   - Some services require others to be enabled first
   - Follow the setup order in this guide

### Verification Commands:
```bash
# Check all services
aws sts get-caller-identity
aws iam list-users
aws s3 ls
aws ec2 describe-instances
aws rds describe-db-instances
aws kms list-keys
aws cloudtrail describe-trails
aws securityhub describe-hub
aws guardduty list-detectors
```

## Next Steps

1. **Complete setup** using this guide
2. **Run compliance evaluation**: `python aws_live/cli.py evaluate`
3. **Review findings** in the database
4. **Fix any failing controls** by adjusting AWS configurations
5. **Re-run evaluation** to verify fixes

## Support

If you encounter issues:
1. Check AWS CloudTrail logs for errors
2. Verify IAM permissions
3. Check service quotas and limits
4. Review AWS documentation for specific services


