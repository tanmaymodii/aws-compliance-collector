#!/usr/bin/env python3
"""
Test script to verify missing controls can now be evaluated
"""

import yaml
import psycopg2
import sys
import os

# Add the aws_live directory to the path
sys.path.append('aws_live')

from cli import ComplianceRunner

def test_missing_controls():
    """Test if the missing controls can now be evaluated"""
    
    # Load config
    with open('aws_live/config.yaml', 'r') as f:
        config = yaml.safe_load(f)
    
    # Create compliance runner
    runner = ComplianceRunner(config)
    
    # Load registry
    with open('aws_live/registry_final.yaml', 'r') as f:
        registry = yaml.safe_load(f)
    
    # Get previously missing controls
    conn = psycopg2.connect('postgresql://protecht:ProtechtCompliance2024!@protecht-pg.cs5ymykeyj6h.us-east-1.rds.amazonaws.com:5432/compliance')
    cur = conn.cursor()
    cur.execute('SELECT DISTINCT control_id FROM findings')
    evaluated_controls = [row[0] for row in cur.fetchall()]
    
    # Find missing controls
    all_controls = [control['id'] for control in registry['controls']]
    missing_controls = [ctrl for ctrl in all_controls if ctrl not in evaluated_controls]
    
    print(f'🔍 TESTING MISSING CONTROLS:')
    print(f'   Total controls: {len(all_controls)}')
    print(f'   Evaluated: {len(evaluated_controls)}')
    print(f'   Missing: {len(missing_controls)}')
    
    # Test a few specific missing controls
    test_controls = [
        'CM-2(2)-Config-Recorder-Enabled',
        'SI-4(1)-GuardDuty-Intrusion-Detection-API', 
        'SC-17-ACM-Certificates',
        'AU-9-CloudWatch-Log-Encryption-API',
        'SC-5-WAF-ALB-Association-Config'
    ]
    
    print(f'\\n🧪 TESTING SPECIFIC CONTROLS:')
    print('=' * 50)
    
    for control_id in test_controls:
        if control_id in missing_controls:
            # Find the control definition
            control_def = None
            for control in registry['controls']:
                if control['id'] == control_id:
                    control_def = control
                    break
            
            if control_def:
                resource_types = control_def.get('resource_types', [])
                print(f'\\n📋 {control_id}:')
                print(f'   Resource types: {resource_types}')
                
                # Test if we can find resources for these types
                evidence = runner.collect_evidence()
                for resource_type in resource_types:
                    resources = runner._find_resources_by_type(evidence, resource_type)
                    print(f'   {resource_type}: {len(resources)} resources found')
        else:
            print(f'\\n✅ {control_id}: Already evaluated')
    
    conn.close()

if __name__ == "__main__":
    test_missing_controls()


