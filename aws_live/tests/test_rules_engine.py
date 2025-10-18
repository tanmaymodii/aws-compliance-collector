"""
Tests for the Rules Engine
"""
import unittest
from datetime import datetime, timezone
import sys
import os

# Add the parent directory to the path
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from evaluator.rules import RulesEngine

class TestRulesEngine(unittest.TestCase):
    def setUp(self):
        self.engine = RulesEngine()
        self.sample_data = {
            'iam': {
                'users': [
                    {
                        'UserName': 'testuser',
                        'MfaDevices': [{'SerialNumber': 'arn:aws:iam::123456789012:mfa/testuser'}],
                        'AccessKeys': [
                            {
                                'AccessKeyId': 'AKIAIOSFODNN7EXAMPLE',
                                'LastUsedDate': '2024-01-01T00:00:00Z'
                            }
                        ]
                    }
                ],
                'account_summary': {
                    'AccountMFAEnabled': 1,
                    'AccountAccessKeysPresent': 0
                }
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
            }
        }
    
    def test_simple_boolean(self):
        """Test simple boolean expressions"""
        self.assertTrue(self.engine.evaluate('true', {}))
        self.assertFalse(self.engine.evaluate('false', {}))
    
    def test_property_access(self):
        """Test property access"""
        result = self.engine.evaluate('iam.account_summary.AccountMFAEnabled', self.sample_data)
        self.assertEqual(result, 1)
    
    def test_array_access(self):
        """Test array access"""
        result = self.engine.evaluate('iam.users[0].UserName', self.sample_data)
        self.assertEqual(result, 'testuser')
    
    def test_length_function(self):
        """Test length function"""
        result = self.engine.evaluate('length(iam.users)', self.sample_data)
        self.assertEqual(result, 1)
    
    def test_days_ago_function(self):
        """Test days_ago function"""
        result = self.engine.evaluate('days_ago("2024-01-01T00:00:00Z")', self.sample_data)
        self.assertGreater(result, 0)
    
    def test_comparison_operators(self):
        """Test comparison operators"""
        self.assertTrue(self.engine.evaluate('iam.account_summary.AccountMFAEnabled == 1', self.sample_data))
        self.assertTrue(self.engine.evaluate('iam.account_summary.AccountMFAEnabled >= 1', self.sample_data))
        self.assertFalse(self.engine.evaluate('iam.account_summary.AccountMFAEnabled == 0', self.sample_data))
    
    def test_logical_operators(self):
        """Test logical operators"""
        self.assertTrue(self.engine.evaluate('iam.account_summary.AccountMFAEnabled == 1 && iam.account_summary.AccountAccessKeysPresent == 0', self.sample_data))
        self.assertFalse(self.engine.evaluate('iam.account_summary.AccountMFAEnabled == 0 || iam.account_summary.AccountAccessKeysPresent == 1', self.sample_data))
    
    def test_complex_expression(self):
        """Test complex expressions"""
        # Test S3 bucket encryption check
        expression = 's3.buckets[0].DefaultEncryption.Rules[0].ApplyServerSideEncryptionByDefault.SSEAlgorithm == "AES256"'
        result = self.engine.evaluate(expression, self.sample_data)
        self.assertTrue(result)
    
    def test_array_literals(self):
        """Test array literals"""
        result = self.engine.evaluate('[1, 2, 3]', {})
        self.assertEqual(result, [1, 2, 3])
    
    def test_string_literals(self):
        """Test string literals"""
        result = self.engine.evaluate('"test string"', {})
        self.assertEqual(result, "test string")
    
    def test_numeric_literals(self):
        """Test numeric literals"""
        self.assertEqual(self.engine.evaluate('42', {}), 42)
        self.assertEqual(self.engine.evaluate('3.14', {}), 3.14)
        self.assertEqual(self.engine.evaluate('-10', {}), -10)

if __name__ == '__main__':
    unittest.main()

