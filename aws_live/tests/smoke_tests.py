#!/usr/bin/env python3
"""
AWS Live Compliance Smoke Tests
- Prove the system works with real AWS resources
- Test per-resource logic and evidence pipeline
- Verify service health and monitoring
"""
import boto3
import json
import logging
import os
import sys
import time
from datetime import datetime, timezone, timedelta
from typing import Dict, Any, List, Optional

# Add the aws_live directory to the path
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from storage.state_sqlite import StateStorage
from storage.evidence import EvidenceStorage
from evaluator.rules import RulesEngine

# Simple registry loader for testing
def load_registry(registry_path):
    import yaml
    with open(registry_path, 'r') as f:
        return yaml.safe_load(f)

logger = logging.getLogger(__name__)

class SmokeTester:
    def __init__(self, region: str = 'us-east-1', profile: Optional[str] = None):
        self.region = region
        self.session = boto3.Session(region_name=region, profile_name=profile)
        self.account_id = self.session.client('sts').get_caller_identity()['Account']
        
        # Initialize components with SQLite database
        self.state_storage = StateStorage('aws_live.db')
        self.evidence_storage = EvidenceStorage(self.session, os.getenv('EVIDENCE_BUCKET', 'test-bucket'))
        self.rules_engine = RulesEngine()
        self.registry = load_registry('aws_live/registry.yaml')
        
        # Test results
        self.test_results = []

    def test_rds_public_access(self) -> Dict[str, Any]:
        """Test RDS public access control (SC-7-RDS-Public-Access)"""
        test_name = "RDS Public Access"
        logger.info(f"Running smoke test: {test_name}")
        
        try:
            rds = self.session.client('rds')
            
            # Find an RDS instance to test with
            instances = rds.describe_db_instances()
            if not instances['DBInstances']:
                return {
                    'test_name': test_name,
                    'status': 'SKIP',
                    'reason': 'No RDS instances found to test with'
                }
            
            test_instance = instances['DBInstances'][0]
            original_public = test_instance['PubliclyAccessible']
            
            try:
                # Modify to public access
                rds.modify_db_instance(
                    DBInstanceIdentifier=test_instance['DBInstanceIdentifier'],
                    PubliclyAccessible=True,
                    ApplyImmediately=True
                )
                
                # Wait for modification to complete
                time.sleep(30)
                
                # Test the control
                resource_arn = f"arn:aws:rds:{self.region}:{self.account_id}:db:{test_instance['DBInstanceIdentifier']}"
                
                # Get current resource state
                current_instance = rds.describe_db_instances(
                    DBInstanceIdentifier=test_instance['DBInstanceIdentifier']
                )['DBInstances'][0]
                
                # Test the pass_if expression
                pass_if_expr = 'resource.PubliclyAccessible == false'
                result = self.rules_engine.evaluate(pass_if_expr, {'resource': current_instance})
                
                if result == False:
                    test_status = 'PASS'
                    test_reason = 'Control correctly identified public access as non-compliant'
                else:
                    test_status = 'FAIL'
                    test_reason = 'Control failed to identify public access as non-compliant'
                
            finally:
                # Restore original setting
                try:
                    rds.modify_db_instance(
                        DBInstanceIdentifier=test_instance['DBInstanceIdentifier'],
                        PubliclyAccessible=original_public,
                        ApplyImmediately=True
                    )
                except Exception as e:
                    logger.warning(f"Failed to restore RDS instance setting: {e}")
            
            return {
                'test_name': test_name,
                'status': test_status,
                'reason': test_reason,
                'resource_arn': resource_arn,
                'control_id': 'SC-7-RDS-Public-Access'
            }
            
        except Exception as e:
            return {
                'test_name': test_name,
                'status': 'ERROR',
                'reason': f'Test failed with error: {e}'
            }

    def test_kms_rotation(self) -> Dict[str, Any]:
        """Test KMS rotation control (SC-12-KMS-Rotation)"""
        test_name = "KMS Rotation"
        logger.info(f"Running smoke test: {test_name}")
        
        try:
            kms = self.session.client('kms')
            
            # Find a KMS key to test with
            keys = kms.list_keys()
            if not keys['Keys']:
                return {
                    'test_name': test_name,
                    'status': 'SKIP',
                    'reason': 'No KMS keys found to test with'
                }
            
            test_key = keys['Keys'][0]
            key_id = test_key['KeyId']
            
            try:
                # Disable rotation
                kms.disable_key_rotation(KeyId=key_id)
                
                # Wait a moment for the change to propagate
                time.sleep(5)
                
                # Test the control
                resource_arn = f"arn:aws:kms:{self.region}:{self.account_id}:key/{key_id}"
                
                # Get current key state
                key_detail = kms.describe_key(KeyId=key_id)
                rotation_status = kms.get_key_rotation_status(KeyId=key_id)
                
                # Test the pass_if expression
                pass_if_expr = 'resource.KeyRotationEnabled == true'
                result = self.rules_engine.evaluate(pass_if_expr, {
                    'resource': {
                        'KeyRotationEnabled': rotation_status['KeyRotationEnabled']
                    }
                })
                
                if result == False:
                    test_status = 'PASS'
                    test_reason = 'Control correctly identified disabled rotation as non-compliant'
                else:
                    test_status = 'FAIL'
                    test_reason = 'Control failed to identify disabled rotation as non-compliant'
                
            finally:
                # Restore rotation
                try:
                    kms.enable_key_rotation(KeyId=key_id)
                except Exception as e:
                    logger.warning(f"Failed to restore KMS key rotation: {e}")
            
            return {
                'test_name': test_name,
                'status': test_status,
                'reason': test_reason,
                'resource_arn': resource_arn,
                'control_id': 'SC-12-KMS-Rotation'
            }
            
        except Exception as e:
            # Handle permission errors gracefully
            if "AccessDeniedException" in str(e) or "not authorized" in str(e):
                return {
                    'test_name': test_name,
                    'status': 'SKIPPED',
                    'reason': f'Test skipped due to insufficient permissions: {e}'
                }
            return {
                'test_name': test_name,
                'status': 'ERROR',
                'reason': f'Test failed with error: {e}'
            }

    def test_evidence_pipeline(self) -> Dict[str, Any]:
        """Test evidence pipeline with proper metadata"""
        test_name = "Evidence Pipeline"
        logger.info(f"Running smoke test: {test_name}")
        
        try:
            # Test canonical key generation
            test_evidence = {
                'test_resource': {
                    'id': 'smoke-test-123',
                    'type': 'test',
                    'status': 'active',
                    'timestamp': datetime.now(timezone.utc).isoformat()
                }
            }
            
            # Test canonical key format generation
            key = self.evidence_storage._generate_canonical_key(
                account_id=self.account_id,
                region=self.region,
                resource_arn=f"arn:aws:test:{self.region}:{self.account_id}:resource/smoke-test-123",
                api_name='smoke_test',
                timestamp=datetime.now(timezone.utc)
            )
            
            # Verify key format
            expected_pattern = f"evidence/{self.account_id}/{self.region}/test/arn-aws-test-{self.region}-{self.account_id}-resource-smoke-test-123/smoke_test/"
            if expected_pattern in key and key.endswith('.json'):
                test_status = 'PASS'
                test_reason = 'Evidence pipeline key format working correctly'
            else:
                test_status = 'FAIL'
                test_reason = f'Key format incorrect. Expected pattern: {expected_pattern}, got: {key}'
            
            return {
                'test_name': test_name,
                'status': test_status,
                'reason': test_reason,
                'evidence_key': key,
                'expected_pattern': expected_pattern
            }
            
        except Exception as e:
            return {
                'test_name': test_name,
                'status': 'ERROR',
                'reason': f'Test failed with error: {e}'
            }

    def test_per_resource_logic(self) -> Dict[str, Any]:
        """Test per-resource logic with helper functions"""
        test_name = "Per-Resource Logic"
        logger.info(f"Running smoke test: {test_name}")
        
        try:
            # Test various per-resource expressions
            test_cases = [
                {
                    'name': 'Simple property access',
                    'expression': 'resource.Encrypted == true',
                    'data': {'resource': {'Encrypted': True}},
                    'expected': True
                },
                {
                    'name': 'Helper function - exists',
                    'expression': 'exists(resource.KmsKeyId)',
                    'data': {'resource': {'KmsKeyId': 'arn:aws:kms:us-east-1:123456789012:key/12345678-1234-1234-1234-123456789012'}},
                    'expected': True
                },
                {
                    'name': 'Helper function - days_ago',
                    'expression': 'days_ago(resource.LastRotated) <= 90',
                    'data': {'resource': {'LastRotated': (datetime.now(timezone.utc) - timedelta(days=30)).isoformat()}},
                    'expected': True
                },
                {
                    'name': 'Helper function - coalesce',
                    'expression': 'coalesce(resource.RetentionInDays, 0) >= 365',
                    'data': {'resource': {'RetentionInDays': 400}},
                    'expected': True
                },
                {
                    'name': 'Complex expression with any',
                    'expression': 'any(resource.EventSelectors)',
                    'data': {'resource': {'EventSelectors': [{'DataResources': [{'Type': 'AWS::S3::Object'}]}]}},
                    'expected': True
                }
            ]
            
            passed_tests = 0
            failed_tests = []
            
            for test_case in test_cases:
                try:
                    logger.debug(f"Testing expression: {test_case['expression']}")
                    result = self.rules_engine.evaluate(test_case['expression'], test_case['data'])
                    logger.debug(f"Result: {result}, Expected: {test_case['expected']}")
                    if result == test_case['expected']:
                        passed_tests += 1
                    else:
                        failed_tests.append({
                            'name': test_case['name'],
                            'expression': test_case['expression'],
                            'expected': test_case['expected'],
                            'actual': result
                        })
                except Exception as e:
                    logger.error(f"Error in test case {test_case['name']}: {e}")
                    failed_tests.append({
                        'name': test_case['name'],
                        'expression': test_case['expression'],
                        'error': str(e)
                    })
            
            if not failed_tests:
                test_status = 'PASS'
                test_reason = f'All {passed_tests} per-resource logic tests passed'
            else:
                test_status = 'FAIL'
                test_reason = f'{len(failed_tests)} tests failed: {[t["name"] for t in failed_tests]}'
            
            return {
                'test_name': test_name,
                'status': test_status,
                'reason': test_reason,
                'passed_tests': passed_tests,
                'failed_tests': failed_tests
            }
            
        except Exception as e:
            return {
                'test_name': test_name,
                'status': 'ERROR',
                'reason': f'Test failed with error: {e}'
            }

    def test_service_health(self) -> Dict[str, Any]:
        """Test service health and monitoring"""
        test_name = "Service Health"
        logger.info(f"Running smoke test: {test_name}")
        
        try:
            health_status = {}
            
            # Check Config
            try:
                config_client = self.session.client('configservice')
                recorders = config_client.describe_configuration_recorders()
                health_status['config'] = {
                    'status': 'healthy',
                    'recorders': len(recorders.get('ConfigurationRecorders', []))
                }
            except Exception as e:
                health_status['config'] = {'status': 'unhealthy', 'error': str(e)}
            
            # Check Security Hub
            try:
                securityhub_client = self.session.client('securityhub')
                hub = securityhub_client.describe_hub()
                health_status['securityhub'] = {
                    'status': 'healthy',
                    'hub_arn': hub.get('HubArn', 'Not found')
                }
            except Exception as e:
                health_status['securityhub'] = {'status': 'unhealthy', 'error': str(e)}
            
            # Check GuardDuty
            try:
                guardduty_client = self.session.client('guardduty')
                detectors = guardduty_client.list_detectors()
                health_status['guardduty'] = {
                    'status': 'healthy',
                    'detectors': len(detectors.get('DetectorIds', []))
                }
            except Exception as e:
                health_status['guardduty'] = {'status': 'unhealthy', 'error': str(e)}
            
            # Check CloudTrail Lake
            try:
                cloudtrail_client = self.session.client('cloudtrail')
                data_stores = cloudtrail_client.list_event_data_stores()
                health_status['cloudtrail_lake'] = {
                    'status': 'healthy',
                    'data_stores': len(data_stores.get('EventDataStores', []))
                }
            except Exception as e:
                health_status['cloudtrail_lake'] = {'status': 'unhealthy', 'error': str(e)}
            
            # Determine overall health
            unhealthy_services = [name for name, status in health_status.items() if status['status'] == 'unhealthy']
            
            if not unhealthy_services:
                test_status = 'PASS'
                test_reason = 'All services are healthy'
            else:
                test_status = 'FAIL'
                test_reason = f'Unhealthy services: {unhealthy_services}'
            
            return {
                'test_name': test_name,
                'status': test_status,
                'reason': test_reason,
                'health_status': health_status
            }
            
        except Exception as e:
            return {
                'test_name': test_name,
                'status': 'ERROR',
                'reason': f'Test failed with error: {e}'
            }

    def run_all_tests(self) -> Dict[str, Any]:
        """Run all smoke tests"""
        logger.info("🧪 Starting AWS Live Compliance Smoke Tests...")
        
        # Run individual tests
        tests = [
            self.test_evidence_pipeline,
            self.test_per_resource_logic,
            self.test_service_health,
            self.test_rds_public_access,
            self.test_kms_rotation
        ]
        
        results = []
        for test_func in tests:
            try:
                result = test_func()
                results.append(result)
                self.test_results.append(result)
            except Exception as e:
                error_result = {
                    'test_name': test_func.__name__.replace('test_', '').replace('_', ' ').title(),
                    'status': 'ERROR',
                    'reason': f'Test function failed: {e}'
                }
                results.append(error_result)
                self.test_results.append(error_result)
        
        # Calculate overall status
        total_tests = len(results)
        passed_tests = len([r for r in results if r['status'] == 'PASS'])
        failed_tests = len([r for r in results if r['status'] == 'FAIL'])
        error_tests = len([r for r in results if r['status'] == 'ERROR'])
        skipped_tests = len([r for r in results if r['status'] == 'SKIP'])
        
        overall_status = 'PASS' if failed_tests == 0 and error_tests == 0 else 'FAIL'
        
        return {
            'timestamp': datetime.now(timezone.utc).isoformat(),
            'region': self.region,
            'account_id': self.account_id,
            'overall_status': overall_status,
            'total_tests': total_tests,
            'passed_tests': passed_tests,
            'failed_tests': failed_tests,
            'error_tests': error_tests,
            'skipped_tests': skipped_tests,
            'test_results': results
        }

def main():
    parser = argparse.ArgumentParser(description='Run AWS Live Compliance smoke tests')
    parser.add_argument('--region', default='us-east-1', help='AWS region to test')
    parser.add_argument('--profile', help='AWS profile to use')
    parser.add_argument('--verbose', '-v', action='store_true', help='Enable verbose logging')
    
    args = parser.parse_args()
    
    # Configure logging
    log_level = logging.DEBUG if args.verbose else logging.INFO
    logging.basicConfig(
        level=log_level,
        format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
    )
    
    # Run tests
    tester = SmokeTester(region=args.region, profile=args.profile)
    results = tester.run_all_tests()
    
    # Print results
    print("\n" + "="*60)
    print("🧪 AWS LIVE COMPLIANCE SMOKE TEST RESULTS")
    print("="*60)
    
    print(f"\n📅 Test Time: {results['timestamp']}")
    print(f"🌍 Region: {results['region']}")
    print(f"🏢 Account: {results['account_id']}")
    print(f"🎯 Overall Status: {results['overall_status']}")
    print(f"📊 Total Tests: {results['total_tests']}")
    print(f"✅ Passed: {results['passed_tests']}")
    print(f"❌ Failed: {results['failed_tests']}")
    print(f"⚠️  Errors: {results['error_tests']}")
    print(f"⏭️  Skipped: {results['skipped_tests']}")
    
    print(f"\n📋 Individual Test Results:")
    for result in results['test_results']:
        status_emoji = {
            'PASS': '✅',
            'FAIL': '❌',
            'ERROR': '⚠️',
            'SKIP': '⏭️'
        }.get(result['status'], '❓')
        
        print(f"  {status_emoji} {result['test_name']}: {result['status']}")
        if result['status'] != 'PASS':
            print(f"    Reason: {result['reason']}")
    
    print("\n" + "="*60)
    
    return results['overall_status'] == 'PASS'

if __name__ == '__main__':
    import argparse
    success = main()
    sys.exit(0 if success else 1)

AWS Live Compliance Smoke Tests
- Prove the system works with real AWS resources
- Test per-resource logic and evidence pipeline
- Verify service health and monitoring
"""
import boto3
import json
import logging
import os
import sys
import time
from datetime import datetime, timezone, timedelta
from typing import Dict, Any, List, Optional

# Add the aws_live directory to the path
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from storage.state_sqlite import StateStorage
from storage.evidence import EvidenceStorage
from evaluator.rules import RulesEngine

# Simple registry loader for testing
def load_registry(registry_path):
    import yaml
    with open(registry_path, 'r') as f:
        return yaml.safe_load(f)

logger = logging.getLogger(__name__)

class SmokeTester:
    def __init__(self, region: str = 'us-east-1', profile: Optional[str] = None):
        self.region = region
        self.session = boto3.Session(region_name=region, profile_name=profile)
        self.account_id = self.session.client('sts').get_caller_identity()['Account']
        
        # Initialize components with SQLite database
        self.state_storage = StateStorage('aws_live.db')
        self.evidence_storage = EvidenceStorage(self.session, os.getenv('EVIDENCE_BUCKET', 'test-bucket'))
        self.rules_engine = RulesEngine()
        self.registry = load_registry('aws_live/registry.yaml')
        
        # Test results
        self.test_results = []

    def test_rds_public_access(self) -> Dict[str, Any]:
        """Test RDS public access control (SC-7-RDS-Public-Access)"""
        test_name = "RDS Public Access"
        logger.info(f"Running smoke test: {test_name}")
        
        try:
            rds = self.session.client('rds')
            
            # Find an RDS instance to test with
            instances = rds.describe_db_instances()
            if not instances['DBInstances']:
                return {
                    'test_name': test_name,
                    'status': 'SKIP',
                    'reason': 'No RDS instances found to test with'
                }
            
            test_instance = instances['DBInstances'][0]
            original_public = test_instance['PubliclyAccessible']
            
            try:
                # Modify to public access
                rds.modify_db_instance(
                    DBInstanceIdentifier=test_instance['DBInstanceIdentifier'],
                    PubliclyAccessible=True,
                    ApplyImmediately=True
                )
                
                # Wait for modification to complete
                time.sleep(30)
                
                # Test the control
                resource_arn = f"arn:aws:rds:{self.region}:{self.account_id}:db:{test_instance['DBInstanceIdentifier']}"
                
                # Get current resource state
                current_instance = rds.describe_db_instances(
                    DBInstanceIdentifier=test_instance['DBInstanceIdentifier']
                )['DBInstances'][0]
                
                # Test the pass_if expression
                pass_if_expr = 'resource.PubliclyAccessible == false'
                result = self.rules_engine.evaluate(pass_if_expr, {'resource': current_instance})
                
                if result == False:
                    test_status = 'PASS'
                    test_reason = 'Control correctly identified public access as non-compliant'
                else:
                    test_status = 'FAIL'
                    test_reason = 'Control failed to identify public access as non-compliant'
                
            finally:
                # Restore original setting
                try:
                    rds.modify_db_instance(
                        DBInstanceIdentifier=test_instance['DBInstanceIdentifier'],
                        PubliclyAccessible=original_public,
                        ApplyImmediately=True
                    )
                except Exception as e:
                    logger.warning(f"Failed to restore RDS instance setting: {e}")
            
            return {
                'test_name': test_name,
                'status': test_status,
                'reason': test_reason,
                'resource_arn': resource_arn,
                'control_id': 'SC-7-RDS-Public-Access'
            }
            
        except Exception as e:
            return {
                'test_name': test_name,
                'status': 'ERROR',
                'reason': f'Test failed with error: {e}'
            }

    def test_kms_rotation(self) -> Dict[str, Any]:
        """Test KMS rotation control (SC-12-KMS-Rotation)"""
        test_name = "KMS Rotation"
        logger.info(f"Running smoke test: {test_name}")
        
        try:
            kms = self.session.client('kms')
            
            # Find a KMS key to test with
            keys = kms.list_keys()
            if not keys['Keys']:
                return {
                    'test_name': test_name,
                    'status': 'SKIP',
                    'reason': 'No KMS keys found to test with'
                }
            
            test_key = keys['Keys'][0]
            key_id = test_key['KeyId']
            
            try:
                # Disable rotation
                kms.disable_key_rotation(KeyId=key_id)
                
                # Wait a moment for the change to propagate
                time.sleep(5)
                
                # Test the control
                resource_arn = f"arn:aws:kms:{self.region}:{self.account_id}:key/{key_id}"
                
                # Get current key state
                key_detail = kms.describe_key(KeyId=key_id)
                rotation_status = kms.get_key_rotation_status(KeyId=key_id)
                
                # Test the pass_if expression
                pass_if_expr = 'resource.KeyRotationEnabled == true'
                result = self.rules_engine.evaluate(pass_if_expr, {
                    'resource': {
                        'KeyRotationEnabled': rotation_status['KeyRotationEnabled']
                    }
                })
                
                if result == False:
                    test_status = 'PASS'
                    test_reason = 'Control correctly identified disabled rotation as non-compliant'
                else:
                    test_status = 'FAIL'
                    test_reason = 'Control failed to identify disabled rotation as non-compliant'
                
            finally:
                # Restore rotation
                try:
                    kms.enable_key_rotation(KeyId=key_id)
                except Exception as e:
                    logger.warning(f"Failed to restore KMS key rotation: {e}")
            
            return {
                'test_name': test_name,
                'status': test_status,
                'reason': test_reason,
                'resource_arn': resource_arn,
                'control_id': 'SC-12-KMS-Rotation'
            }
            
        except Exception as e:
            # Handle permission errors gracefully
            if "AccessDeniedException" in str(e) or "not authorized" in str(e):
                return {
                    'test_name': test_name,
                    'status': 'SKIPPED',
                    'reason': f'Test skipped due to insufficient permissions: {e}'
                }
            return {
                'test_name': test_name,
                'status': 'ERROR',
                'reason': f'Test failed with error: {e}'
            }

    def test_evidence_pipeline(self) -> Dict[str, Any]:
        """Test evidence pipeline with proper metadata"""
        test_name = "Evidence Pipeline"
        logger.info(f"Running smoke test: {test_name}")
        
        try:
            # Test canonical key generation
            test_evidence = {
                'test_resource': {
                    'id': 'smoke-test-123',
                    'type': 'test',
                    'status': 'active',
                    'timestamp': datetime.now(timezone.utc).isoformat()
                }
            }
            
            # Test canonical key format generation
            key = self.evidence_storage._generate_canonical_key(
                account_id=self.account_id,
                region=self.region,
                resource_arn=f"arn:aws:test:{self.region}:{self.account_id}:resource/smoke-test-123",
                api_name='smoke_test',
                timestamp=datetime.now(timezone.utc)
            )
            
            # Verify key format
            expected_pattern = f"evidence/{self.account_id}/{self.region}/test/arn-aws-test-{self.region}-{self.account_id}-resource-smoke-test-123/smoke_test/"
            if expected_pattern in key and key.endswith('.json'):
                test_status = 'PASS'
                test_reason = 'Evidence pipeline key format working correctly'
            else:
                test_status = 'FAIL'
                test_reason = f'Key format incorrect. Expected pattern: {expected_pattern}, got: {key}'
            
            return {
                'test_name': test_name,
                'status': test_status,
                'reason': test_reason,
                'evidence_key': key,
                'expected_pattern': expected_pattern
            }
            
        except Exception as e:
            return {
                'test_name': test_name,
                'status': 'ERROR',
                'reason': f'Test failed with error: {e}'
            }

    def test_per_resource_logic(self) -> Dict[str, Any]:
        """Test per-resource logic with helper functions"""
        test_name = "Per-Resource Logic"
        logger.info(f"Running smoke test: {test_name}")
        
        try:
            # Test various per-resource expressions
            test_cases = [
                {
                    'name': 'Simple property access',
                    'expression': 'resource.Encrypted == true',
                    'data': {'resource': {'Encrypted': True}},
                    'expected': True
                },
                {
                    'name': 'Helper function - exists',
                    'expression': 'exists(resource.KmsKeyId)',
                    'data': {'resource': {'KmsKeyId': 'arn:aws:kms:us-east-1:123456789012:key/12345678-1234-1234-1234-123456789012'}},
                    'expected': True
                },
                {
                    'name': 'Helper function - days_ago',
                    'expression': 'days_ago(resource.LastRotated) <= 90',
                    'data': {'resource': {'LastRotated': (datetime.now(timezone.utc) - timedelta(days=30)).isoformat()}},
                    'expected': True
                },
                {
                    'name': 'Helper function - coalesce',
                    'expression': 'coalesce(resource.RetentionInDays, 0) >= 365',
                    'data': {'resource': {'RetentionInDays': 400}},
                    'expected': True
                },
                {
                    'name': 'Complex expression with any',
                    'expression': 'any(resource.EventSelectors)',
                    'data': {'resource': {'EventSelectors': [{'DataResources': [{'Type': 'AWS::S3::Object'}]}]}},
                    'expected': True
                }
            ]
            
            passed_tests = 0
            failed_tests = []
            
            for test_case in test_cases:
                try:
                    logger.debug(f"Testing expression: {test_case['expression']}")
                    result = self.rules_engine.evaluate(test_case['expression'], test_case['data'])
                    logger.debug(f"Result: {result}, Expected: {test_case['expected']}")
                    if result == test_case['expected']:
                        passed_tests += 1
                    else:
                        failed_tests.append({
                            'name': test_case['name'],
                            'expression': test_case['expression'],
                            'expected': test_case['expected'],
                            'actual': result
                        })
                except Exception as e:
                    logger.error(f"Error in test case {test_case['name']}: {e}")
                    failed_tests.append({
                        'name': test_case['name'],
                        'expression': test_case['expression'],
                        'error': str(e)
                    })
            
            if not failed_tests:
                test_status = 'PASS'
                test_reason = f'All {passed_tests} per-resource logic tests passed'
            else:
                test_status = 'FAIL'
                test_reason = f'{len(failed_tests)} tests failed: {[t["name"] for t in failed_tests]}'
            
            return {
                'test_name': test_name,
                'status': test_status,
                'reason': test_reason,
                'passed_tests': passed_tests,
                'failed_tests': failed_tests
            }
            
        except Exception as e:
            return {
                'test_name': test_name,
                'status': 'ERROR',
                'reason': f'Test failed with error: {e}'
            }

    def test_service_health(self) -> Dict[str, Any]:
        """Test service health and monitoring"""
        test_name = "Service Health"
        logger.info(f"Running smoke test: {test_name}")
        
        try:
            health_status = {}
            
            # Check Config
            try:
                config_client = self.session.client('configservice')
                recorders = config_client.describe_configuration_recorders()
                health_status['config'] = {
                    'status': 'healthy',
                    'recorders': len(recorders.get('ConfigurationRecorders', []))
                }
            except Exception as e:
                health_status['config'] = {'status': 'unhealthy', 'error': str(e)}
            
            # Check Security Hub
            try:
                securityhub_client = self.session.client('securityhub')
                hub = securityhub_client.describe_hub()
                health_status['securityhub'] = {
                    'status': 'healthy',
                    'hub_arn': hub.get('HubArn', 'Not found')
                }
            except Exception as e:
                health_status['securityhub'] = {'status': 'unhealthy', 'error': str(e)}
            
            # Check GuardDuty
            try:
                guardduty_client = self.session.client('guardduty')
                detectors = guardduty_client.list_detectors()
                health_status['guardduty'] = {
                    'status': 'healthy',
                    'detectors': len(detectors.get('DetectorIds', []))
                }
            except Exception as e:
                health_status['guardduty'] = {'status': 'unhealthy', 'error': str(e)}
            
            # Check CloudTrail Lake
            try:
                cloudtrail_client = self.session.client('cloudtrail')
                data_stores = cloudtrail_client.list_event_data_stores()
                health_status['cloudtrail_lake'] = {
                    'status': 'healthy',
                    'data_stores': len(data_stores.get('EventDataStores', []))
                }
            except Exception as e:
                health_status['cloudtrail_lake'] = {'status': 'unhealthy', 'error': str(e)}
            
            # Determine overall health
            unhealthy_services = [name for name, status in health_status.items() if status['status'] == 'unhealthy']
            
            if not unhealthy_services:
                test_status = 'PASS'
                test_reason = 'All services are healthy'
            else:
                test_status = 'FAIL'
                test_reason = f'Unhealthy services: {unhealthy_services}'
            
            return {
                'test_name': test_name,
                'status': test_status,
                'reason': test_reason,
                'health_status': health_status
            }
            
        except Exception as e:
            return {
                'test_name': test_name,
                'status': 'ERROR',
                'reason': f'Test failed with error: {e}'
            }

    def run_all_tests(self) -> Dict[str, Any]:
        """Run all smoke tests"""
        logger.info("🧪 Starting AWS Live Compliance Smoke Tests...")
        
        # Run individual tests
        tests = [
            self.test_evidence_pipeline,
            self.test_per_resource_logic,
            self.test_service_health,
            self.test_rds_public_access,
            self.test_kms_rotation
        ]
        
        results = []
        for test_func in tests:
            try:
                result = test_func()
                results.append(result)
                self.test_results.append(result)
            except Exception as e:
                error_result = {
                    'test_name': test_func.__name__.replace('test_', '').replace('_', ' ').title(),
                    'status': 'ERROR',
                    'reason': f'Test function failed: {e}'
                }
                results.append(error_result)
                self.test_results.append(error_result)
        
        # Calculate overall status
        total_tests = len(results)
        passed_tests = len([r for r in results if r['status'] == 'PASS'])
        failed_tests = len([r for r in results if r['status'] == 'FAIL'])
        error_tests = len([r for r in results if r['status'] == 'ERROR'])
        skipped_tests = len([r for r in results if r['status'] == 'SKIP'])
        
        overall_status = 'PASS' if failed_tests == 0 and error_tests == 0 else 'FAIL'
        
        return {
            'timestamp': datetime.now(timezone.utc).isoformat(),
            'region': self.region,
            'account_id': self.account_id,
            'overall_status': overall_status,
            'total_tests': total_tests,
            'passed_tests': passed_tests,
            'failed_tests': failed_tests,
            'error_tests': error_tests,
            'skipped_tests': skipped_tests,
            'test_results': results
        }

def main():
    parser = argparse.ArgumentParser(description='Run AWS Live Compliance smoke tests')
    parser.add_argument('--region', default='us-east-1', help='AWS region to test')
    parser.add_argument('--profile', help='AWS profile to use')
    parser.add_argument('--verbose', '-v', action='store_true', help='Enable verbose logging')
    
    args = parser.parse_args()
    
    # Configure logging
    log_level = logging.DEBUG if args.verbose else logging.INFO
    logging.basicConfig(
        level=log_level,
        format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
    )
    
    # Run tests
    tester = SmokeTester(region=args.region, profile=args.profile)
    results = tester.run_all_tests()
    
    # Print results
    print("\n" + "="*60)
    print("🧪 AWS LIVE COMPLIANCE SMOKE TEST RESULTS")
    print("="*60)
    
    print(f"\n📅 Test Time: {results['timestamp']}")
    print(f"🌍 Region: {results['region']}")
    print(f"🏢 Account: {results['account_id']}")
    print(f"🎯 Overall Status: {results['overall_status']}")
    print(f"📊 Total Tests: {results['total_tests']}")
    print(f"✅ Passed: {results['passed_tests']}")
    print(f"❌ Failed: {results['failed_tests']}")
    print(f"⚠️  Errors: {results['error_tests']}")
    print(f"⏭️  Skipped: {results['skipped_tests']}")
    
    print(f"\n📋 Individual Test Results:")
    for result in results['test_results']:
        status_emoji = {
            'PASS': '✅',
            'FAIL': '❌',
            'ERROR': '⚠️',
            'SKIP': '⏭️'
        }.get(result['status'], '❓')
        
        print(f"  {status_emoji} {result['test_name']}: {result['status']}")
        if result['status'] != 'PASS':
            print(f"    Reason: {result['reason']}")
    
    print("\n" + "="*60)
    
    return results['overall_status'] == 'PASS'

if __name__ == '__main__':
    import argparse
    success = main()
    sys.exit(0 if success else 1)








