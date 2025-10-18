#!/usr/bin/env python3
"""
Smoke Test: SSH Security Group
Expected: AC-3/SC-7 should fail within ~1-2 minutes when SSH is opened
"""
import time
import boto3
from aws_live.events.sqs_consumer import handle_event
from aws_live.storage.state import StateManager

def test_ssh_security_group():
    """Test that opening SSH on a security group triggers compliance failures"""
    
    # 1. Create a test security group with SSH (port 22) open
    ec2 = boto3.client('ec2')
    
    # Create security group
    response = ec2.create_security_group(
        GroupName='test-ssh-open',
        Description='Test security group with SSH open'
    )
    sg_id = response['GroupId']
    
    # Add SSH rule (this should trigger AC-3/SC-7 failures)
    ec2.authorize_security_group_ingress(
        GroupId=sg_id,
        IpPermissions=[{
            'IpProtocol': 'tcp',
            'FromPort': 22,
            'ToPort': 22,
            'IpRanges': [{'CidrIp': '0.0.0.0/0'}]
        }]
    )
    
    print(f"Created security group {sg_id} with SSH open")
    
    # 2. Wait for event processing (1-2 minutes)
    print("Waiting for event processing...")
    time.sleep(120)
    
    # 3. Check findings - should show FAIL for AC-3/SC-7
    state = StateManager()
    
    # Query findings for this security group
    findings = state.get_findings_for_resource(f"arn:aws:ec2:us-east-1:123456789012:security-group/{sg_id}")
    
    failures = [f for f in findings if f['status'] == 'FAIL']
    print(f"Found {len(failures)} compliance failures:")
    for failure in failures:
        print(f"  - {failure['control_id']}: {failure['reason']}")
    
    # 4. Cleanup
    ec2.delete_security_group(GroupId=sg_id)
    print(f"Cleaned up security group {sg_id}")
    
    # 5. Verify expected failures
    expected_controls = ['AC-3-Security-Groups', 'SC-7-Private-Subnets']
    found_controls = [f['control_id'] for f in failures]
    
    for control in expected_controls:
        if control in found_controls:
            print(f"✓ {control} correctly failed")
        else:
            print(f"✗ {control} did not fail as expected")
    
    return len(failures) >= len(expected_controls)

if __name__ == "__main__":
    success = test_ssh_security_group()
    print(f"Smoke test {'PASSED' if success else 'FAILED'}")

