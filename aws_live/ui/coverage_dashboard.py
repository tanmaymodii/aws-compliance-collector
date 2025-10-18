"""
Coverage Dashboard - Shows Native/Custom/Mixed counts and unknowns with fix hints
"""
import argparse
import json
import sys
import os
from datetime import datetime
from typing import Dict, Any, List, Optional
import logging

# Add the parent directory to the path
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from storage.state import StateStorage
from registry.load import get_registry_loader

logger = logging.getLogger(__name__)

class CoverageDashboard:
    def __init__(self, database_url: str, registry_path: str):
        self.state_storage = StateStorage(database_url)
        self.registry_loader = get_registry_loader(registry_path)
    
    def get_coverage_summary(self) -> Dict[str, Any]:
        """Get coverage summary by automation path"""
        summary = self.state_storage.get_findings_summary()
        controls = self.registry_loader.get_all_controls()
        
        # Group controls by automation path
        native_controls = []
        custom_controls = []
        mixed_controls = []
        
        for control in controls:
            automation_path = control.get('automation_path', 'Custom')
            if automation_path == 'Native':
                native_controls.append(control['id'])
            elif automation_path == 'Custom':
                custom_controls.append(control['id'])
            elif automation_path == 'Mixed':
                mixed_controls.append(control['id'])
        
        # Count findings by automation path
        coverage = {
            'native': {
                'total_controls': len(native_controls),
                'pass': 0,
                'fail': 0,
                'unknown': 0
            },
            'custom': {
                'total_controls': len(custom_controls),
                'pass': 0,
                'fail': 0,
                'unknown': 0
            },
            'mixed': {
                'total_controls': len(mixed_controls),
                'pass': 0,
                'fail': 0,
                'unknown': 0
            }
        }
        
        # Count findings by control
        by_control = summary.get('by_control', {})
        for control_id, status_counts in by_control.items():
            control = self.registry_loader.get_control_by_id(control_id)
            if not control:
                continue
            
            automation_path = control.get('automation_path', 'Custom')
            path_key = automation_path.lower()
            
            if path_key in coverage:
                coverage[path_key]['pass'] += status_counts.get('PASS', 0)
                coverage[path_key]['fail'] += status_counts.get('FAIL', 0)
                coverage[path_key]['unknown'] += status_counts.get('UNKNOWN', 0)
        
        return coverage
    
    def get_unknowns_with_fix_hints(self) -> List[Dict[str, Any]]:
        """Get unknown findings with suggested remediation"""
        unknowns = []
        
        # Get all findings
        all_findings = []
        for control in self.registry_loader.get_all_controls():
            control_id = control['id']
            findings = self.state_storage.get_findings_by_control(control_id)
            all_findings.extend(findings)
        
        # Filter unknowns
        unknown_findings = [f for f in all_findings if f['status'] == 'UNKNOWN']
        
        for finding in unknown_findings:
            control_id = finding['control_id']
            resource_arn = finding['resource_arn']
            error_message = finding.get('error_message', '')
            
            # Get control details
            control = self.registry_loader.get_control_by_id(control_id)
            if not control:
                continue
            
            # Generate fix hints based on error message and control type
            fix_hints = self._generate_fix_hints(control, resource_arn, error_message)
            
            unknowns.append({
                'control_id': control_id,
                'control_title': control.get('title', 'Unknown Control'),
                'resource_arn': resource_arn,
                'resource_type': finding['resource_type'],
                'error_message': error_message,
                'fix_hints': fix_hints,
                'evaluated_at': finding['evaluated_at']
            })
        
        return unknowns
    
    def _generate_fix_hints(self, control: Dict[str, Any], resource_arn: str, error_message: str) -> List[str]:
        """Generate fix hints based on control and error"""
        hints = []
        control_id = control.get('id', '')
        resource_type = resource_arn.split(':')[2] if ':' in resource_arn else 'unknown'
        
        # KMS permission errors
        if 'AccessDenied' in error_message and 'kms' in error_message.lower():
            hints.append(f"Add kms:GetKeyRotationStatus permission for key {resource_arn}")
            hints.append("Update KMS key policy to allow read access for compliance role")
            hints.append("Ensure compliance role has kms:DescribeKey permission")
        
        # IAM permission errors
        elif 'AccessDenied' in error_message and 'iam' in error_message.lower():
            hints.append(f"Add iam:GetAccountSummary permission for compliance role")
            hints.append("Ensure compliance role has iam:ListUsers and iam:ListPolicies permissions")
            hints.append("Check if IAM permissions are restricted by SCPs")
        
        # S3 permission errors
        elif 'AccessDenied' in error_message and 's3' in error_message.lower():
            hints.append(f"Add s3:GetBucketEncryption permission for bucket {resource_arn}")
            hints.append("Ensure compliance role has s3:GetPublicAccessBlock permission")
            hints.append("Check bucket policy for compliance role access")
        
        # Config permission errors
        elif 'AccessDenied' in error_message and 'config' in error_message.lower():
            hints.append("Enable AWS Config in the account and region")
            hints.append("Add config:GetComplianceDetailsByConfigRule permission")
            hints.append("Ensure Config rules are enabled and running")
        
        # Security Hub permission errors
        elif 'AccessDenied' in error_message and 'securityhub' in error_message.lower():
            hints.append("Enable Security Hub in the account and region")
            hints.append("Add securityhub:GetFindings permission for compliance role")
            hints.append("Ensure Security Hub standards are enabled")
        
        # GuardDuty permission errors
        elif 'AccessDenied' in error_message and 'guardduty' in error_message.lower():
            hints.append("Enable GuardDuty in the account and region")
            hints.append("Add guardduty:ListDetectors permission for compliance role")
            hints.append("Ensure GuardDuty detectors are active")
        
        # CloudTrail permission errors
        elif 'AccessDenied' in error_message and 'cloudtrail' in error_message.lower():
            hints.append("Enable CloudTrail in the account and region")
            hints.append("Add cloudtrail:DescribeTrails permission for compliance role")
            hints.append("Ensure CloudTrail is logging to S3")
        
        # Generic permission errors
        elif 'AccessDenied' in error_message:
            hints.append("Check IAM permissions for compliance role")
            hints.append("Verify service-specific permissions are granted")
            hints.append("Check for SCP restrictions on the account")
        
        # Network/connectivity errors
        elif 'timeout' in error_message.lower() or 'connection' in error_message.lower():
            hints.append("Check network connectivity to AWS services")
            hints.append("Verify VPC endpoints are configured if using private subnets")
            hints.append("Check security group rules for outbound HTTPS access")
        
        # Resource not found errors
        elif 'not found' in error_message.lower() or 'does not exist' in error_message.lower():
            hints.append("Verify the resource exists in the specified region")
            hints.append("Check if resource was deleted or moved")
            hints.append("Ensure you're checking the correct AWS account")
        
        # Add control-specific hints
        if 'AC-2' in control_id and 'MFA' in control_id:
            hints.append("Enable MFA for IAM users in the AWS Console")
            hints.append("Use AWS CLI: aws iam create-virtual-mfa-device")
        
        elif 'SC-28' in control_id and 'encryption' in control_id.lower():
            hints.append("Enable encryption at rest for the resource")
            hints.append("Check if encryption is enabled by default in the account")
            hints.append("Verify KMS key permissions for encryption")
        
        elif 'AC-22' in control_id and 'public' in control_id.lower():
            hints.append("Enable S3 bucket public access block")
            hints.append("Remove public read permissions from bucket policy")
            hints.append("Check bucket ACL for public access")
        
        return hints
    
    def get_health_metrics(self) -> Dict[str, Any]:
        """Get health metrics for the system"""
        summary = self.state_storage.get_findings_summary()
        
        # Calculate success rate
        total_findings = sum(summary.get('by_status', {}).values())
        pass_count = summary.get('by_status', {}).get('PASS', 0)
        success_rate = (pass_count / total_findings * 100) if total_findings > 0 else 0
        
        # Calculate unknown rate
        unknown_count = summary.get('by_status', {}).get('UNKNOWN', 0)
        unknown_rate = (unknown_count / total_findings * 100) if total_findings > 0 else 0
        
        return {
            'total_resources': summary.get('total_resources', 0),
            'total_findings': summary.get('total_findings', 0),
            'success_rate': round(success_rate, 2),
            'unknown_rate': round(unknown_rate, 2),
            'last_updated': summary.get('generated_at', 'Unknown')
        }
    
    def display_coverage_dashboard(self):
        """Display the coverage dashboard"""
        print("=" * 80)
        print("AWS LIVE COMPLIANCE - COVERAGE DASHBOARD")
        print("=" * 80)
        print(f"Generated: {datetime.utcnow().isoformat()}")
        print()
        
        # Coverage summary
        coverage = self.get_coverage_summary()
        print("COVERAGE BY AUTOMATION PATH:")
        print("-" * 40)
        
        for path, stats in coverage.items():
            total = stats['pass'] + stats['fail'] + stats['unknown']
            pass_rate = (stats['pass'] / total * 100) if total > 0 else 0
            unknown_rate = (stats['unknown'] / total * 100) if total > 0 else 0
            
            print(f"{path.upper()}:")
            print(f"  Controls: {stats['total_controls']}")
            print(f"  Findings: {total} (Pass: {stats['pass']}, Fail: {stats['fail']}, Unknown: {stats['unknown']})")
            print(f"  Pass Rate: {pass_rate:.1f}%")
            print(f"  Unknown Rate: {unknown_rate:.1f}%")
            print()
        
        # Health metrics
        health = self.get_health_metrics()
        print("HEALTH METRICS:")
        print("-" * 40)
        print(f"Total Resources: {health['total_resources']}")
        print(f"Total Findings: {health['total_findings']}")
        print(f"Success Rate: {health['success_rate']}%")
        print(f"Unknown Rate: {health['unknown_rate']}%")
        print(f"Last Updated: {health['last_updated']}")
        print()
        
        # Unknowns with fix hints
        unknowns = self.get_unknowns_with_fix_hints()
        if unknowns:
            print(f"UNKNOWNS WITH FIX HINTS ({len(unknowns)} total):")
            print("-" * 40)
            
            for i, unknown in enumerate(unknowns[:10], 1):  # Show first 10
                print(f"{i}. {unknown['control_id']} - {unknown['control_title']}")
                print(f"   Resource: {unknown['resource_arn']}")
                print(f"   Error: {unknown['error_message']}")
                print(f"   Fix Hints:")
                for hint in unknown['fix_hints'][:3]:  # Show first 3 hints
                    print(f"     • {hint}")
                print()
            
            if len(unknowns) > 10:
                print(f"   ... and {len(unknowns) - 10} more unknowns")
                print()
        else:
            print("No unknowns found! 🎉")
            print()
    
    def export_coverage_data(self, output_file: str):
        """Export coverage data to JSON"""
        data = {
            'coverage': self.get_coverage_summary(),
            'unknowns': self.get_unknowns_with_fix_hints(),
            'health': self.get_health_metrics(),
            'exported_at': datetime.utcnow().isoformat()
        }
        
        with open(output_file, 'w') as f:
            json.dump(data, f, indent=2, default=str)
        
        print(f"Coverage data exported to {output_file}")

def main():
    parser = argparse.ArgumentParser(description='AWS Live Compliance Coverage Dashboard')
    parser.add_argument('--database-url', required=True, help='PostgreSQL connection string')
    parser.add_argument('--registry-path', default='registry/registry.yaml', help='Path to registry YAML')
    parser.add_argument('--export', help='Export data to JSON file')
    
    args = parser.parse_args()
    
    # Configure logging
    logging.basicConfig(level=logging.INFO)
    
    try:
        dashboard = CoverageDashboard(args.database_url, args.registry_path)
        
        if args.export:
            dashboard.export_coverage_data(args.export)
        else:
            dashboard.display_coverage_dashboard()
            
    except Exception as e:
        print(f"Error: {e}")
        sys.exit(1)

if __name__ == '__main__':
    main()

