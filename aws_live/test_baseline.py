"""
Test script to validate baseline functionality
"""
import os
import sys
import json
import tempfile
from unittest.mock import Mock, patch
import boto3

# Add the aws_live directory to the path
sys.path.append(os.path.dirname(os.path.abspath(__file__)))

from cli import ComplianceRunner

def create_test_config():
    """Create a test configuration"""
    return {
        'region': 'us-east-1',
        'profile': 'default',
        'evidence_bucket': 'test-compliance-evidence',
        'database_url': 'postgresql://test:test@localhost:5432/test_compliance',
        'registry_path': 'registry/registry.yaml'
    }

def create_mock_evidence():
    """Create mock evidence data for testing"""
    return {
        'iam': {
            'account_summary': {
                'AccountMFAEnabled': 1,
                'AccountAccessKeysPresent': 0
            },
            'password_policy': {
                'MinimumPasswordLength': 14,
                'RequireUppercaseCharacters': True,
                'RequireLowercaseCharacters': True,
                'RequireNumbers': True,
                'RequireSymbols': True,
                'MaxPasswordAge': 90,
                'PasswordReusePrevention': 24
            },
            'users': [
                {
                    'UserName': 'testuser',
                    'MfaDevices': [{'SerialNumber': 'arn:aws:iam::123456789012:mfa/testuser'}],
                    'AccessKeys': []
                }
            ]
        },
        's3': {
            'buckets': [
                {
                    'Name': 'test-bucket',
                    'DefaultEncryption': {'Rules': [{'ApplyServerSideEncryptionByDefault': {'SSEAlgorithm': 'AES256'}}]},
                    'PublicAccessBlock': {
                        'BlockPublicAcls': True,
                        'BlockPublicPolicy': True,
                        'IgnorePublicAcls': True,
                        'RestrictPublicBuckets': True
                    }
                }
            ]
        },
        'ec2': {
            'instances': [
                {
                    'InstanceId': 'i-1234567890abcdef0',
                    'State': {'Name': 'running'},
                    'Encrypted': True
                }
            ],
            'volumes': [
                {
                    'VolumeId': 'vol-1234567890abcdef0',
                    'Encrypted': True
                }
            ]
        }
    }

def test_rules_engine():
    """Test the rules engine with sample data"""
    print("Testing Rules Engine...")
    
    from evaluator.rules import RulesEngine
    engine = RulesEngine()
    
    # Test data
    test_data = {
        'iam': {
            'account_summary': {'AccountMFAEnabled': 1, 'AccountAccessKeysPresent': 0},
            'password_policy': {'MinimumPasswordLength': 14, 'RequireUppercaseCharacters': True}
        }
    }
    
    # Test expressions
    expressions = [
        ('iam.account_summary.AccountMFAEnabled == 1', True),
        ('iam.password_policy.MinimumPasswordLength >= 14', True),
        ('iam.password_policy.RequireUppercaseCharacters == true', True),
        ('iam.account_summary.AccountAccessKeysPresent == 0', True)
    ]
    
    for expr, expected in expressions:
        result = engine.evaluate(expr, test_data)
        status = "✅" if result == expected else "❌"
        print(f"  {status} {expr} -> {result} (expected {expected})")
    
    print("Rules Engine test completed\n")

def test_collectors():
    """Test collectors with mocked AWS clients"""
    print("Testing Collectors...")
    
    # Mock boto3 session
    mock_session = Mock()
    mock_client = Mock()
    mock_session.client.return_value = mock_client
    
    # Mock responses
    mock_client.get_account_summary.return_value = {
        'Summary': {'AccountMFAEnabled': 1, 'AccountAccessKeysPresent': 0}
    }
    mock_client.get_account_password_policy.return_value = {
        'PasswordPolicy': {'MinimumPasswordLength': 14}
    }
    mock_client.list_users.return_value = {'Users': []}
    mock_client.list_policies.return_value = {'Policies': []}
    mock_client.list_account_aliases.return_value = {'AccountAliases': []}
    
    # Test IAM collector
    from collectors.iam import IAMCollector
    iam_collector = IAMCollector(mock_session)
    
    try:
        result = iam_collector.collect_account_summary()
        status = "✅" if 'account_summary' in result else "❌"
        print(f"  {status} IAM Account Summary collection")
    except Exception as e:
        print(f"  ❌ IAM Account Summary collection failed: {e}")
    
    print("Collectors test completed\n")

def test_evidence_storage():
    """Test evidence storage with mocked S3"""
    print("Testing Evidence Storage...")
    
    # Mock boto3 session and S3 client
    mock_session = Mock()
    mock_s3 = Mock()
    mock_session.client.return_value = mock_s3
    
    # Mock S3 responses
    mock_s3.put_object.return_value = {'ETag': 'test-etag'}
    
    from storage.evidence import EvidenceStorage
    evidence_storage = EvidenceStorage(mock_session, 'test-bucket')
    
    try:
        test_evidence = {'test': 'data', 'timestamp': '2024-01-01T00:00:00Z'}
        key = evidence_storage.write_evidence('test-control', 'test-resource', test_evidence)
        status = "✅" if key else "❌"
        print(f"  {status} Evidence storage write")
    except Exception as e:
        print(f"  ❌ Evidence storage write failed: {e}")
    
    print("Evidence Storage test completed\n")

def test_database_operations():
    """Test database operations with mocked PostgreSQL"""
    print("Testing Database Operations...")
    
    # Mock psycopg2
    with patch('psycopg2.connect') as mock_connect:
        mock_conn = Mock()
        mock_cursor = Mock()
        
        # Set up context manager behavior
        mock_connect.return_value.__enter__ = Mock(return_value=mock_conn)
        mock_connect.return_value.__exit__ = Mock(return_value=None)
        mock_conn.cursor.return_value.__enter__ = Mock(return_value=mock_cursor)
        mock_conn.cursor.return_value.__exit__ = Mock(return_value=None)
        
        from storage.state import StateStorage
        state_storage = StateStorage('postgresql://test:test@localhost:5432/test')
        
        try:
            # Test resource upsert
            result = state_storage.upsert_resource(
                'arn:aws:iam::123456789012:user/test',
                'aws.iam.user',
                'us-east-1',
                '123456789012',
                {'UserName': 'test'},
                {'Environment': 'test'}
            )
            status = "✅" if result else "❌"
            print(f"  {status} Resource upsert")
            
            # Test finding upsert
            result = state_storage.upsert_finding(
                'test-control',
                'arn:aws:iam::123456789012:user/test',
                'aws.iam.user',
                'PASS',
                {'test': 'evidence'}
            )
            status = "✅" if result else "❌"
            print(f"  {status} Finding upsert")
            
        except Exception as e:
            print(f"  ❌ Database operations failed: {e}")
    
    print("Database Operations test completed\n")

def test_registry_loading():
    """Test registry loading"""
    print("Testing Registry Loading...")
    
    try:
        import yaml
        with open('registry.yaml', 'r') as f:
            registry = yaml.safe_load(f)
        
        controls = registry.get('controls', [])
        status = "✅" if len(controls) > 0 else "❌"
        print(f"  {status} Registry loaded with {len(controls)} controls")
        
        # Check for required fields
        required_fields = ['id', 'title', 'resource_types', 'pass_if']
        for control in controls[:5]:  # Check first 5 controls
            missing_fields = [field for field in required_fields if field not in control]
            if missing_fields:
                print(f"  ❌ Control {control.get('id', 'unknown')} missing fields: {missing_fields}")
            else:
                print(f"  ✅ Control {control['id']} has all required fields")
        
    except Exception as e:
        print(f"  ❌ Registry loading failed: {e}")
    
    print("Registry Loading test completed\n")

def main():
    """Run all tests"""
    print("=" * 60)
    print("AWS LIVE COMPLIANCE - BASELINE VALIDATION")
    print("=" * 60)
    print()
    
    # Run tests
    test_rules_engine()
    test_collectors()
    test_evidence_storage()
    test_database_operations()
    test_registry_loading()
    
    print("=" * 60)
    print("BASELINE VALIDATION COMPLETE")
    print("=" * 60)
    print()
    print("Next steps:")
    print("1. Set up PostgreSQL database")
    print("2. Create S3 bucket for evidence")
    print("3. Configure AWS credentials")
    print("4. Run: python cli.py --config config.yaml")

if __name__ == '__main__':
    main()
