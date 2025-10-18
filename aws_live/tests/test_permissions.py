"""
Tests for permission handling and error cases
"""
import unittest
from unittest.mock import Mock, patch
import sys
import os

# Add the parent directory to the path
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from collectors.kms import KMSCollector

class TestPermissions(unittest.TestCase):
    def setUp(self):
        self.mock_session = Mock()
        self.mock_kms = Mock()
        self.mock_session.client.return_value = self.mock_kms
        self.collector = KMSCollector(self.mock_session)
    
    def test_kms_access_denied(self):
        """Test KMS access denied handling"""
        from botocore.exceptions import ClientError
        
        # Mock AccessDenied error
        error = ClientError(
            error_response={'Error': {'Code': 'AccessDenied', 'Message': 'User is not authorized'}},
            operation_name='GetKeyRotationStatus'
        )
        self.mock_kms.get_key_rotation_status.side_effect = error
        
        # Mock successful key listing
        self.mock_kms.get_paginator.return_value.paginate.return_value = [
            {'Keys': [{'KeyId': 'test-key', 'KeyArn': 'arn:aws:kms:us-east-1:123456789012:key/test-key'}]}
        ]
        
        # Mock describe key
        self.mock_kms.describe_key.return_value = {
            'KeyMetadata': {
                'KeyId': 'test-key',
                'Arn': 'arn:aws:kms:us-east-1:123456789012:key/test-key',
                'AWSAccountId': '123456789012',
                'CreationDate': '2024-01-01T00:00:00Z',
                'Enabled': True,
                'Description': 'Test key',
                'KeyUsage': 'ENCRYPT_DECRYPT',
                'KeyState': 'Enabled',
                'Origin': 'AWS_KMS',
                'KeyManager': 'CUSTOMER'
            }
        }
        
        # Mock get key policy
        self.mock_kms.get_key_policy.return_value = {'Policy': '{"Version":"2012-10-17","Statement":[]}'}
        
        # Collect data
        result = self.collector.collect_keys()
        
        # Verify that access denied is handled gracefully
        self.assertIn('keys', result)
        self.assertEqual(len(result['keys']), 1)
        self.assertEqual(result['keys'][0]['KeyRotationEnabled'], False)  # Should default to False on error
    
    def test_missing_permissions_graceful_handling(self):
        """Test that missing permissions are handled gracefully"""
        from botocore.exceptions import ClientError
        
        # Mock various permission errors
        errors = [
            ClientError(
                error_response={'Error': {'Code': 'AccessDenied', 'Message': 'Access Denied'}},
                operation_name='SomeOperation'
            ),
            ClientError(
                error_response={'Error': {'Code': 'UnauthorizedOperation', 'Message': 'Unauthorized'}},
                operation_name='SomeOperation'
            ),
            ClientError(
                error_response={'Error': {'Code': 'Forbidden', 'Message': 'Forbidden'}},
                operation_name='SomeOperation'
            )
        ]
        
        for error in errors:
            self.mock_kms.get_paginator.return_value.paginate.side_effect = error
            
            result = self.collector.collect_keys()
            
            # Should return error information instead of crashing
            self.assertIn('error', result)
            self.assertIn('timestamp', result)

if __name__ == '__main__':
    unittest.main()

