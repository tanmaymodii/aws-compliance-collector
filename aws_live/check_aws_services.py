#!/usr/bin/env python3
"""
AWS Services Status Checker
This script checks which AWS services are enabled and ready for compliance testing.
"""

import boto3
from botocore.exceptions import ClientError, NoCredentialsError

class AWSServicesChecker:
    def __init__(self):
        self.session = boto3.Session()
        self.region = 'us-east-1'
        self.results = {}
        
    def check_service(self, service_name, check_function):
        """Check if a service is enabled and working"""
        try:
            result = check_function()
            self.results[service_name] = {'status': 'ENABLED', 'details': result}
            return True
        except ClientError as e:
            error_code = e.response['Error']['Code']
            if error_code in ['AccessDenied', 'UnauthorizedOperation']:
                self.results[service_name] = {'status': 'NO_ACCESS', 'details': str(e)}
            elif error_code in ['InvalidParameterValue', 'ValidationException']:
                self.results[service_name] = {'status': 'NOT_ENABLED', 'details': str(e)}
            else:
                self.results[service_name] = {'status': 'ERROR', 'details': str(e)}
            return False
        except NoCredentialsError:
            self.results[service_name] = {'status': 'NO_CREDENTIALS', 'details': 'AWS credentials not found'}
            return False
        except Exception as e:
            self.results[service_name] = {'status': 'ERROR', 'details': str(e)}
            return False
    
    def check_iam(self):
        """Check IAM service"""
        iam = self.session.client('iam')
        response = iam.get_account_summary()
        return f"Account ID: {response['SummaryMap']['AccountId']}"
    
    def check_s3(self):
        """Check S3 service"""
        s3 = self.session.client('s3')
        response = s3.list_buckets()
        return f"Buckets: {len(response['Buckets'])}"
    
    def check_ec2(self):
        """Check EC2 service"""
        ec2 = self.session.client('ec2')
        response = ec2.describe_regions()
        return f"Regions: {len(response['Regions'])}"
    
    def check_rds(self):
        """Check RDS service"""
        rds = self.session.client('rds')
        response = rds.describe_db_instances()
        return f"DB Instances: {len(response['DBInstances'])}"
    
    def check_kms(self):
        """Check KMS service"""
        kms = self.session.client('kms')
        response = kms.list_keys()
        return f"Keys: {len(response['Keys'])}"
    
    def check_cloudtrail(self):
        """Check CloudTrail service"""
        cloudtrail = self.session.client('cloudtrail')
        response = cloudtrail.describe_trails()
        return f"Trails: {len(response['trailList'])}"
    
    def check_cloudwatch(self):
        """Check CloudWatch service"""
        cloudwatch = self.session.client('cloudwatch')
        response = cloudwatch.list_metrics()
        return f"Metrics: {len(response['Metrics'])}"
    
    def check_logs(self):
        """Check CloudWatch Logs service"""
        logs = self.session.client('logs')
        response = logs.describe_log_groups()
        return f"Log Groups: {len(response['logGroups'])}"
    
    def check_securityhub(self):
        """Check Security Hub service"""
        securityhub = self.session.client('securityhub')
        response = securityhub.describe_hub()
        return f"Hub ARN: {response['HubArn']}"
    
    def check_guardduty(self):
        """Check GuardDuty service"""
        guardduty = self.session.client('guardduty')
        response = guardduty.list_detectors()
        return f"Detectors: {len(response['DetectorIds'])}"
    
    def check_inspector(self):
        """Check Inspector service"""
        inspector = self.session.client('inspector2')
        response = inspector.list_findings()
        return f"Findings: {len(response['findings'])}"
    
    def check_config(self):
        """Check Config service"""
        config = self.session.client('config')
        response = config.describe_configuration_recorders()
        return f"Recorders: {len(response['ConfigurationRecorders'])}"
    
    def check_vpc(self):
        """Check VPC service"""
        ec2 = self.session.client('ec2')
        response = ec2.describe_vpcs()
        return f"VPCs: {len(response['Vpcs'])}"
    
    def check_elbv2(self):
        """Check ELBv2 service"""
        elbv2 = self.session.client('elbv2')
        response = elbv2.describe_load_balancers()
        return f"Load Balancers: {len(response['LoadBalancers'])}"
    
    def check_apigateway(self):
        """Check API Gateway service"""
        apigateway = self.session.client('apigateway')
        response = apigateway.get_rest_apis()
        return f"APIs: {len(response['items'])}"
    
    def check_cloudfront(self):
        """Check CloudFront service"""
        cloudfront = self.session.client('cloudfront')
        response = cloudfront.list_distributions()
        return f"Distributions: {len(response['DistributionList']['Items'])}"
    
    def check_route53(self):
        """Check Route53 service"""
        route53 = self.session.client('route53')
        response = route53.list_hosted_zones()
        return f"Hosted Zones: {len(response['HostedZones'])}"
    
    def check_lambda(self):
        """Check Lambda service"""
        lambda_client = self.session.client('lambda')
        response = lambda_client.list_functions()
        return f"Functions: {len(response['Functions'])}"
    
    def check_ecs(self):
        """Check ECS service"""
        ecs = self.session.client('ecs')
        response = ecs.list_clusters()
        return f"Clusters: {len(response['clusterArns'])}"
    
    def check_elasticsearch(self):
        """Check Elasticsearch service"""
        es = self.session.client('es')
        response = es.list_domain_names()
        return f"Domains: {len(response['DomainNames'])}"
    
    def check_sagemaker(self):
        """Check SageMaker service"""
        sagemaker = self.session.client('sagemaker')
        response = sagemaker.list_notebook_instances()
        return f"Notebook Instances: {len(response['NotebookInstances'])}"
    
    def check_codebuild(self):
        """Check CodeBuild service"""
        codebuild = self.session.client('codebuild')
        response = codebuild.list_projects()
        return f"Projects: {len(response['projects'])}"
    
    def check_backup(self):
        """Check Backup service"""
        backup = self.session.client('backup')
        response = backup.list_backup_plans()
        return f"Backup Plans: {len(response['BackupPlansList'])}"
    
    def check_efs(self):
        """Check EFS service"""
        efs = self.session.client('efs')
        response = efs.describe_file_systems()
        return f"File Systems: {len(response['FileSystems'])}"
    
    def check_fsx(self):
        """Check FSx service"""
        fsx = self.session.client('fsx')
        response = fsx.describe_file_systems()
        return f"File Systems: {len(response['FileSystems'])}"
    
    def check_dynamodb(self):
        """Check DynamoDB service"""
        dynamodb = self.session.client('dynamodb')
        response = dynamodb.list_tables()
        return f"Tables: {len(response['TableNames'])}"
    
    def check_redshift(self):
        """Check Redshift service"""
        redshift = self.session.client('redshift')
        response = redshift.describe_clusters()
        return f"Clusters: {len(response['Clusters'])}"
    
    def check_elasticache(self):
        """Check ElastiCache service"""
        elasticache = self.session.client('elasticache')
        response = elasticache.describe_cache_clusters()
        return f"Cache Clusters: {len(response['CacheClusters'])}"
    
    def check_dms(self):
        """Check DMS service"""
        dms = self.session.client('dms')
        response = dms.describe_replication_instances()
        return f"Replication Instances: {len(response['ReplicationInstances'])}"
    
    def check_acm(self):
        """Check ACM service"""
        acm = self.session.client('acm')
        response = acm.list_certificates()
        return f"Certificates: {len(response['CertificateSummaryList'])}"
    
    def check_sns(self):
        """Check SNS service"""
        sns = self.session.client('sns')
        response = sns.list_topics()
        return f"Topics: {len(response['Topics'])}"
    
    def check_ssm(self):
        """Check SSM service"""
        ssm = self.session.client('ssm')
        response = ssm.describe_instance_information()
        return f"Managed Instances: {len(response['InstanceInformationList'])}"
    
    def check_organizations(self):
        """Check Organizations service"""
        orgs = self.session.client('organizations')
        response = orgs.describe_organization()
        return f"Organization ID: {response['Organization']['Id']}"
    
    def check_cognito(self):
        """Check Cognito service"""
        cognito = self.session.client('cognito-idp')
        response = cognito.list_user_pools(MaxResults=1)
        return f"User Pools: {response['UserPools']}"
    
    def check_directconnect(self):
        """Check DirectConnect service"""
        directconnect = self.session.client('directconnect')
        response = directconnect.describe_connections()
        return f"Connections: {len(response['connections'])}"
    
    def check_codepipeline(self):
        """Check CodePipeline service"""
        codepipeline = self.session.client('codepipeline')
        response = codepipeline.list_pipelines()
        return f"Pipelines: {len(response['pipelines'])}"
    
    def run_all_checks(self):
        """Run all service checks"""
        print("🔍 CHECKING AWS SERVICES STATUS...")
        print("=" * 50)
        
        # Define all services and their check functions
        services = {
            'IAM': self.check_iam,
            'S3': self.check_s3,
            'EC2': self.check_ec2,
            'RDS': self.check_rds,
            'KMS': self.check_kms,
            'CloudTrail': self.check_cloudtrail,
            'CloudWatch': self.check_cloudwatch,
            'Logs': self.check_logs,
            'SecurityHub': self.check_securityhub,
            'GuardDuty': self.check_guardduty,
            'Inspector': self.check_inspector,
            'Config': self.check_config,
            'VPC': self.check_vpc,
            'ELBv2': self.check_elbv2,
            'APIGateway': self.check_apigateway,
            'CloudFront': self.check_cloudfront,
            'Route53': self.check_route53,
            'Lambda': self.check_lambda,
            'ECS': self.check_ecs,
            'Elasticsearch': self.check_elasticsearch,
            'SageMaker': self.check_sagemaker,
            'CodeBuild': self.check_codebuild,
            'Backup': self.check_backup,
            'EFS': self.check_efs,
            'FSx': self.check_fsx,
            'DynamoDB': self.check_dynamodb,
            'Redshift': self.check_redshift,
            'ElastiCache': self.check_elasticache,
            'DMS': self.check_dms,
            'ACM': self.check_acm,
            'SNS': self.check_sns,
            'SSM': self.check_ssm,
            'Organizations': self.check_organizations,
            'Cognito': self.check_cognito,
            'DirectConnect': self.check_directconnect,
            'CodePipeline': self.check_codepipeline
        }
        
        enabled_count = 0
        total_count = len(services)
        
        for service_name, check_function in services.items():
            print(f"\n{service_name}:", end=" ")
            if self.check_service(service_name, check_function):
                enabled_count += 1
                print(f"✅ ENABLED - {self.results[service_name]['details']}")
            else:
                status = self.results[service_name]['status']
                if status == 'NO_CREDENTIALS':
                    print("❌ NO CREDENTIALS")
                elif status == 'NO_ACCESS':
                    print("❌ NO ACCESS")
                elif status == 'NOT_ENABLED':
                    print("⚠️ NOT ENABLED")
                else:
                    print(f"❌ ERROR - {self.results[service_name]['details']}")
        
        print(f"\n📊 SUMMARY:")
        print(f"Enabled: {enabled_count}/{total_count} services")
        print(f"Coverage: {(enabled_count/total_count)*100:.1f}%")
        
        if enabled_count < total_count:
            print(f"\n⚠️ {total_count - enabled_count} services need to be enabled")
            print("Run: python aws_live/setup_aws_services.py")
        else:
            print("\n✅ All services are ready for compliance testing!")
            print("Run: python aws_live/cli.py evaluate")

if __name__ == "__main__":
    checker = AWSServicesChecker()
    checker.run_all_checks()


