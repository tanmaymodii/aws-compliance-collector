"""
Simple Dashboard - Displays compliance status and findings
"""
import argparse
import json
import sys
import os
from datetime import datetime
from typing import Dict, Any

# Add the aws_live directory to the path
sys.path.append(os.path.dirname(os.path.abspath(__file__)))

from storage.state import StateStorage

class ComplianceDashboard:
    def __init__(self, database_url: str):
        self.state_storage = StateStorage(database_url)
    
    def display_summary(self):
        """Display compliance summary"""
        summary = self.state_storage.get_findings_summary()
        
        print("=" * 60)
        print("AWS LIVE COMPLIANCE DASHBOARD")
        print("=" * 60)
        print(f"Generated: {summary.get('generated_at', 'Unknown')}")
        print()
        
        # Overall status
        by_status = summary.get('by_status', {})
        total = sum(by_status.values())
        
        print("OVERALL STATUS:")
        print(f"  Total Findings: {total}")
        print(f"  Pass: {by_status.get('PASS', 0)} ({by_status.get('PASS', 0)/total*100:.1f}% if total > 0 else 0)")
        print(f"  Fail: {by_status.get('FAIL', 0)} ({by_status.get('FAIL', 0)/total*100:.1f}% if total > 0 else 0)")
        print(f"  Unknown: {by_status.get('UNKNOWN', 0)} ({by_status.get('UNKNOWN', 0)/total*100:.1f}% if total > 0 else 0)")
        print()
        
        # By control
        by_control = summary.get('by_control', {})
        if by_control:
            print("BY CONTROL:")
            for control_id, status_counts in sorted(by_control.items()):
                control_total = sum(status_counts.values())
                pass_count = status_counts.get('PASS', 0)
                fail_count = status_counts.get('FAIL', 0)
                unknown_count = status_counts.get('UNKNOWN', 0)
                
                status_icon = "✅" if fail_count == 0 and unknown_count == 0 else "❌" if fail_count > 0 else "⚠️"
                
                print(f"  {status_icon} {control_id}: {pass_count}P/{fail_count}F/{unknown_count}U ({control_total} total)")
            print()
        
        # Resources
        print("RESOURCES:")
        print(f"  Total Resources: {summary.get('total_resources', 0)}")
        print(f"  Total Findings: {summary.get('total_findings', 0)}")
        print()
    
    def display_control_details(self, control_id: str):
        """Display details for a specific control"""
        findings = self.state_storage.get_findings_by_control(control_id)
        
        if not findings:
            print(f"No findings found for control {control_id}")
            return
        
        print(f"DETAILS FOR CONTROL: {control_id}")
        print("=" * 60)
        
        # Group by status
        by_status = {}
        for finding in findings:
            status = finding['status']
            if status not in by_status:
                by_status[status] = []
            by_status[status].append(finding)
        
        for status, status_findings in by_status.items():
            status_icon = "✅" if status == "PASS" else "❌" if status == "FAIL" else "⚠️"
            print(f"\n{status_icon} {status} ({len(status_findings)} findings):")
            
            for finding in status_findings[:10]:  # Show first 10
                print(f"  • {finding['resource_arn']}")
                if finding.get('error_message'):
                    print(f"    Error: {finding['error_message']}")
            
            if len(status_findings) > 10:
                print(f"  ... and {len(status_findings) - 10} more")
    
    def display_failed_controls(self):
        """Display only failed controls"""
        summary = self.state_storage.get_findings_summary()
        by_control = summary.get('by_control', {})
        
        print("FAILED CONTROLS:")
        print("=" * 60)
        
        failed_controls = []
        for control_id, status_counts in by_control.items():
            if status_counts.get('FAIL', 0) > 0:
                failed_controls.append((control_id, status_counts))
        
        if not failed_controls:
            print("No failed controls found! 🎉")
            return
        
        for control_id, status_counts in failed_controls:
            fail_count = status_counts.get('FAIL', 0)
            pass_count = status_counts.get('PASS', 0)
            unknown_count = status_counts.get('UNKNOWN', 0)
            total = sum(status_counts.values())
            
            print(f"❌ {control_id}: {fail_count} failures out of {total} total")
            print(f"   Status: {pass_count}P/{fail_count}F/{unknown_count}U")
            print()
    
    def export_json(self, output_file: str):
        """Export all data as JSON"""
        summary = self.state_storage.get_findings_summary()
        
        # Get all findings
        all_findings = []
        for control_id in summary.get('by_control', {}).keys():
            findings = self.state_storage.get_findings_by_control(control_id)
            all_findings.extend(findings)
        
        export_data = {
            'summary': summary,
            'findings': all_findings,
            'exported_at': datetime.utcnow().isoformat()
        }
        
        with open(output_file, 'w') as f:
            json.dump(export_data, f, indent=2, default=str)
        
        print(f"Data exported to {output_file}")

def main():
    parser = argparse.ArgumentParser(description='AWS Live Compliance Dashboard')
    parser.add_argument('--database-url', required=True, help='PostgreSQL connection string')
    parser.add_argument('--control', help='Show details for specific control')
    parser.add_argument('--failed-only', action='store_true', help='Show only failed controls')
    parser.add_argument('--export', help='Export data to JSON file')
    
    args = parser.parse_args()
    
    try:
        dashboard = ComplianceDashboard(args.database_url)
        
        if args.export:
            dashboard.export_json(args.export)
        elif args.control:
            dashboard.display_control_details(args.control)
        elif args.failed_only:
            dashboard.display_failed_controls()
        else:
            dashboard.display_summary()
            
    except Exception as e:
        print(f"Error: {e}")
        sys.exit(1)

if __name__ == '__main__':
    main()

