#!/usr/bin/env python3
"""
Smoke Test: KMS Key Rotation
Expected: SC-12 should fail when rotation is disabled; unknown if policy blocks read
"""
import time
import boto3
from aws_live.events.sqs_consumer import handle_event
from aws_live.storage.state import StateManager

def test_kms_rotation():
    """Test that disabling KMS rotation triggers compliance failures"""
    
    # 1. Create a test KMS key
    kms = boto3.client('kms')
    
    response = kms.create_key(
        Description='Test KMS key for rotation test',
        KeyUsage='ENCRYPT_DECRYPT',
        KeySpec='SYMMETRIC_DEFAULT'
    )
    key_id = response['KeyMetadata']['KeyId']
    key_arn = response['KeyMetadata']['Arn']
    
    print(f"Created KMS key {key_id}")
    
    # 2. Disable rotation (this should trigger SC-12 failure)
    try:
        kms.disable_key_rotation(KeyId=key_id)
        print(f"Disabled rotation for key {key_id}")
    except Exception as e:
        print(f"Could not disable rotation: {e}")
        print("This might be due to policy restrictions - should result in UNKNOWN status")
    
    # 3. Wait for event processing (1-2 minutes)
    print("Waiting for event processing...")
    time.sleep(120)
    
    # 4. Check findings - should show FAIL for SC-12 or UNKNOWN if policy blocks
    state = StateManager()
    
    # Query findings for this KMS key
    findings = state.get_findings_for_resource(key_arn)
    
    kms_findings = [f for f in findings if f['control_id'] == 'SC-12-KMS-Rotation']
    
    if kms_findings:
        finding = kms_findings[0]
        print(f"KMS rotation finding: {finding['status']} - {finding['reason']}")
        
        if finding['status'] == 'FAIL':
            print("✓ SC-12 correctly failed due to disabled rotation")
            success = True
        elif finding['status'] == 'UNKNOWN':
            print("✓ SC-12 correctly unknown due to policy restrictions")
            print("  Fix: Add KMS read permissions to compliance role")
            success = True
        else:
            print(f"✗ SC-12 unexpected status: {finding['status']}")
            success = False
    else:
        print("✗ No SC-12 finding found")
        success = False
    
    # 5. Cleanup
    try:
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
        print(f"Scheduled deletion for key {key_id}")
    except Exception as e:
        print(f"Could not schedule deletion: {e}")
    
    return success

if __name__ == "__main__":
    success = test_kms_rotation()
    print(f"Smoke test {'PASSED' if success else 'FAILED'}")

