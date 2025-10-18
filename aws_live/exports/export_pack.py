"""
Export Pack Generator - Generate compliance export packages for auditors
"""
import json
import csv
import zipfile
import logging
from datetime import datetime, timezone
from typing import Dict, Any, List, Optional
import io
import os

logger = logging.getLogger(__name__)

class ExportPackGenerator:
    def __init__(self, state_storage, evidence_storage):
        self.state_storage = state_storage
        self.evidence_storage = evidence_storage
    
    def generate_fedramp_export(self, tenant_id: str = None, 
                               compliance_level: str = 'moderate') -> Dict[str, Any]:
        """Generate a FedRAMP export package"""
        try:
            # Get all findings
            findings = self.state_storage.get_all_findings(tenant_id)
            
            # Get all resources
            resources = self.state_storage.get_all_resources(tenant_id)
            
            # Get evidence index
            evidence_index = self.evidence_storage.get_evidence_index()
            
            # Generate export package
            export_package = {
                'metadata': {
                    'export_type': 'fedramp',
                    'compliance_level': compliance_level,
                    'tenant_id': tenant_id,
                    'export_timestamp': datetime.now(timezone.utc).isoformat(),
                    'total_findings': len(findings),
                    'total_resources': len(resources),
                    'total_evidence_files': len(evidence_index.get('evidence_mappings', []))
                },
                'findings': findings,
                'resources': resources,
                'evidence_index': evidence_index,
                'coverage_summary': self._generate_coverage_summary(findings),
                'compliance_summary': self._generate_compliance_summary(findings)
            }
            
            return export_package
            
        except Exception as e:
            logger.error(f"Failed to generate FedRAMP export: {e}")
            return {'error': str(e)}
    
    def generate_export_zip(self, export_package: Dict[str, Any], 
                          output_path: str = None) -> str:
        """Generate a ZIP file with the export package"""
        try:
            if not output_path:
                timestamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
                output_path = f"compliance_export_{timestamp}.zip"
            
            with zipfile.ZipFile(output_path, 'w', zipfile.ZIP_DEFLATED) as zipf:
                # Add findings CSV
                findings_csv = self._generate_findings_csv(export_package['findings'])
                zipf.writestr('findings.csv', findings_csv)
                
                # Add coverage JSON
                coverage_json = json.dumps(export_package['coverage_summary'], indent=2)
                zipf.writestr('coverage.json', coverage_json)
                
                # Add evidence index
                evidence_index_json = json.dumps(export_package['evidence_index'], indent=2)
                zipf.writestr('evidence_index.json', evidence_index_json)
                
                # Add compliance summary
                compliance_summary_json = json.dumps(export_package['compliance_summary'], indent=2)
                zipf.writestr('compliance_summary.json', compliance_summary_json)
                
                # Add metadata
                metadata_json = json.dumps(export_package['metadata'], indent=2)
                zipf.writestr('metadata.json', metadata_json)
                
                # Add signatures if available
                signatures = self._generate_signatures(export_package)
                if signatures:
                    signatures_json = json.dumps(signatures, indent=2)
                    zipf.writestr('signatures.json', signatures_json)
                
                # Add detailed findings JSON
                findings_json = json.dumps(export_package['findings'], indent=2)
                zipf.writestr('findings_detailed.json', findings_json)
                
                # Add resources JSON
                resources_json = json.dumps(export_package['resources'], indent=2)
                zipf.writestr('resources.json', resources_json)
            
            logger.info(f"Generated export ZIP: {output_path}")
            return output_path
            
        except Exception as e:
            logger.error(f"Failed to generate export ZIP: {e}")
            raise
    
    def _generate_findings_csv(self, findings: List[Dict[str, Any]]) -> str:
        """Generate findings CSV"""
        try:
            output = io.StringIO()
            writer = csv.writer(output)
            
            # Write header
            writer.writerow([
                'Control ID',
                'Control Title',
                'Resource ARN',
                'Resource Type',
                'Status',
                'Reason',
                'Account ID',
                'Region',
                'Last Evaluated',
                'Evidence References'
            ])
            
            # Write findings
            for finding in findings:
                writer.writerow([
                    finding.get('control_id', ''),
                    finding.get('control_title', ''),
                    finding.get('resource_arn', ''),
                    finding.get('resource_type', ''),
                    finding.get('status', ''),
                    finding.get('reason', ''),
                    finding.get('account_id', ''),
                    finding.get('region', ''),
                    finding.get('last_evaluated', ''),
                    '; '.join(finding.get('evidence_refs', []))
                ])
            
            return output.getvalue()
            
        except Exception as e:
            logger.error(f"Failed to generate findings CSV: {e}")
            return ""
    
    def _generate_coverage_summary(self, findings: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Generate coverage summary"""
        try:
            # Count by status
            status_counts = {}
            control_counts = {}
            account_counts = {}
            region_counts = {}
            
            for finding in findings:
                status = finding.get('status', 'unknown')
                control_id = finding.get('control_id', 'unknown')
                account_id = finding.get('account_id', 'unknown')
                region = finding.get('region', 'unknown')
                
                status_counts[status] = status_counts.get(status, 0) + 1
                control_counts[control_id] = control_counts.get(control_id, 0) + 1
                account_counts[account_id] = account_counts.get(account_id, 0) + 1
                region_counts[region] = region_counts.get(region, 0) + 1
            
            return {
                'total_findings': len(findings),
                'status_breakdown': status_counts,
                'control_breakdown': control_counts,
                'account_breakdown': account_counts,
                'region_breakdown': region_counts,
                'coverage_percentage': self._calculate_coverage_percentage(findings)
            }
            
        except Exception as e:
            logger.error(f"Failed to generate coverage summary: {e}")
            return {}
    
    def _generate_compliance_summary(self, findings: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Generate compliance summary"""
        try:
            # Group by control
            control_summaries = {}
            
            for finding in findings:
                control_id = finding.get('control_id')
                if control_id not in control_summaries:
                    control_summaries[control_id] = {
                        'control_id': control_id,
                        'total_resources': 0,
                        'pass_count': 0,
                        'fail_count': 0,
                        'unknown_count': 0,
                        'compliance_percentage': 0.0
                    }
                
                summary = control_summaries[control_id]
                summary['total_resources'] += 1
                
                status = finding.get('status', 'unknown')
                if status == 'PASS':
                    summary['pass_count'] += 1
                elif status == 'FAIL':
                    summary['fail_count'] += 1
                else:
                    summary['unknown_count'] += 1
                
                # Calculate compliance percentage
                if summary['total_resources'] > 0:
                    summary['compliance_percentage'] = (
                        summary['pass_count'] / summary['total_resources'] * 100
                    )
            
            return {
                'total_controls': len(control_summaries),
                'control_summaries': list(control_summaries.values()),
                'overall_compliance': self._calculate_overall_compliance(control_summaries)
            }
            
        except Exception as e:
            logger.error(f"Failed to generate compliance summary: {e}")
            return {}
    
    def _calculate_coverage_percentage(self, findings: List[Dict[str, Any]]) -> float:
        """Calculate coverage percentage"""
        try:
            if not findings:
                return 0.0
            
            # Count unique control-resource combinations
            unique_combinations = set()
            for finding in findings:
                control_id = finding.get('control_id')
                resource_arn = finding.get('resource_arn')
                if control_id and resource_arn:
                    unique_combinations.add(f"{control_id}:{resource_arn}")
            
            # This is a simplified calculation
            # In practice, you'd compare against expected coverage
            return min(100.0, len(unique_combinations) / 1000 * 100)
            
        except Exception as e:
            logger.error(f"Failed to calculate coverage percentage: {e}")
            return 0.0
    
    def _calculate_overall_compliance(self, control_summaries: Dict[str, Any]) -> float:
        """Calculate overall compliance percentage"""
        try:
            if not control_summaries:
                return 0.0
            
            total_pass = sum(s['pass_count'] for s in control_summaries.values())
            total_resources = sum(s['total_resources'] for s in control_summaries.values())
            
            if total_resources == 0:
                return 0.0
            
            return (total_pass / total_resources) * 100
            
        except Exception as e:
            logger.error(f"Failed to calculate overall compliance: {e}")
            return 0.0
    
    def _generate_signatures(self, export_package: Dict[str, Any]) -> Dict[str, Any]:
        """Generate digital signatures for the export package"""
        try:
            # This would integrate with the evidence storage signing functionality
            signatures = {
                'export_package_signature': {
                    'algorithm': 'RSASSA_PKCS1_V1_5_SHA_256',
                    'signed_at': datetime.now(timezone.utc).isoformat(),
                    'signature': 'placeholder_signature'  # Would be actual signature
                },
                'findings_signature': {
                    'algorithm': 'RSASSA_PKCS1_V1_5_SHA_256',
                    'signed_at': datetime.now(timezone.utc).isoformat(),
                    'signature': 'placeholder_signature'  # Would be actual signature
                }
            }
            
            return signatures
            
        except Exception as e:
            logger.error(f"Failed to generate signatures: {e}")
            return {}
    
    def generate_control_signals(self, findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Generate control signals for external systems"""
        try:
            signals = []
            
            for finding in findings:
                signal = {
                    'control_id': finding.get('control_id'),
                    'subject_arn': finding.get('resource_arn'),
                    'status': finding.get('status'),
                    'observed_at': finding.get('last_evaluated'),
                    'evidence_refs': finding.get('evidence_refs', []),
                    'reason': finding.get('reason'),
                    'account_id': finding.get('account_id'),
                    'region': finding.get('region'),
                    'resource_type': finding.get('resource_type')
                }
                signals.append(signal)
            
            return signals
            
        except Exception as e:
            logger.error(f"Failed to generate control signals: {e}")
            return []
    
    def export_control_signals(self, signals: List[Dict[str, Any]], 
                              output_format: str = 'json') -> str:
        """Export control signals in specified format"""
        try:
            if output_format == 'json':
                return json.dumps(signals, indent=2)
            elif output_format == 'csv':
                return self._generate_signals_csv(signals)
            else:
                raise ValueError(f"Unsupported output format: {output_format}")
                
        except Exception as e:
            logger.error(f"Failed to export control signals: {e}")
            return ""
    
    def _generate_signals_csv(self, signals: List[Dict[str, Any]]) -> str:
        """Generate control signals CSV"""
        try:
            output = io.StringIO()
            writer = csv.writer(output)
            
            # Write header
            writer.writerow([
                'Control ID',
                'Subject ARN',
                'Status',
                'Observed At',
                'Evidence Refs',
                'Reason',
                'Account ID',
                'Region',
                'Resource Type'
            ])
            
            # Write signals
            for signal in signals:
                writer.writerow([
                    signal.get('control_id', ''),
                    signal.get('subject_arn', ''),
                    signal.get('status', ''),
                    signal.get('observed_at', ''),
                    '; '.join(signal.get('evidence_refs', [])),
                    signal.get('reason', ''),
                    signal.get('account_id', ''),
                    signal.get('region', ''),
                    signal.get('resource_type', '')
                ])
            
            return output.getvalue()
            
        except Exception as e:
            logger.error(f"Failed to generate signals CSV: {e}")
            return ""
    
    def generate_audit_report(self, tenant_id: str = None, 
                            start_date: str = None, end_date: str = None) -> Dict[str, Any]:
        """Generate an audit report"""
        try:
            # Get audit logs
            audit_logs = self.state_storage.get_audit_logs(
                tenant_id, start_time=start_date, end_time=end_date
            )
            
            # Get findings for the period
            findings = self.state_storage.get_findings_by_date_range(
                tenant_id, start_date, end_date
            )
            
            # Generate report
            report = {
                'metadata': {
                    'tenant_id': tenant_id,
                    'start_date': start_date,
                    'end_date': end_date,
                    'generated_at': datetime.now(timezone.utc).isoformat(),
                    'total_audit_entries': len(audit_logs),
                    'total_findings': len(findings)
                },
                'audit_summary': self._generate_audit_summary(audit_logs),
                'compliance_summary': self._generate_compliance_summary(findings),
                'recommendations': self._generate_recommendations(findings, audit_logs)
            }
            
            return report
            
        except Exception as e:
            logger.error(f"Failed to generate audit report: {e}")
            return {'error': str(e)}
    
    def _generate_audit_summary(self, audit_logs: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Generate audit summary"""
        try:
            # Count by action
            action_counts = {}
            user_counts = {}
            
            for log in audit_logs:
                action = log.get('action', 'unknown')
                user_id = log.get('user_id', 'unknown')
                
                action_counts[action] = action_counts.get(action, 0) + 1
                user_counts[user_id] = user_counts.get(user_id, 0) + 1
            
            return {
                'total_entries': len(audit_logs),
                'action_breakdown': action_counts,
                'user_breakdown': user_counts,
                'most_active_user': max(user_counts.items(), key=lambda x: x[1])[0] if user_counts else None
            }
            
        except Exception as e:
            logger.error(f"Failed to generate audit summary: {e}")
            return {}
    
    def _generate_recommendations(self, findings: List[Dict[str, Any]], 
                                audit_logs: List[Dict[str, Any]]) -> List[str]:
        """Generate recommendations based on findings and audit logs"""
        try:
            recommendations = []
            
            # Analyze findings
            fail_count = sum(1 for f in findings if f.get('status') == 'FAIL')
            unknown_count = sum(1 for f in findings if f.get('status') == 'UNKNOWN')
            
            if fail_count > 0:
                recommendations.append(f"Address {fail_count} failed compliance findings")
            
            if unknown_count > 0:
                recommendations.append(f"Investigate {unknown_count} unknown compliance findings")
            
            # Analyze audit logs
            if len(audit_logs) < 10:
                recommendations.append("Increase audit logging for better compliance tracking")
            
            return recommendations
            
        except Exception as e:
            logger.error(f"Failed to generate recommendations: {e}")
            return []

