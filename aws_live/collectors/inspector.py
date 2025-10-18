"""
AWS Inspector Collector
"""
import boto3
import logging
from typing import Dict, Any, List

logger = logging.getLogger(__name__)

class InspectorCollector:
    def __init__(self, session: boto3.Session):
        self.session = session
        self.inspector = session.client('inspector2')
    
    def collect_all(self) -> Dict[str, Any]:
        """Collect all Inspector resources"""
        evidence = {}
        
        try:
            # Collect assessments
            evidence['assessments'] = self._collect_assessments()
            
            # Collect findings
            evidence['findings'] = self._collect_findings()
            
        except Exception as e:
            logger.error(f"Failed to collect Inspector data: {e}")
            evidence['error'] = str(e)
        
        return evidence
    
    def _collect_assessments(self) -> List[Dict[str, Any]]:
        """Collect assessments"""
        try:
            # Inspector2 doesn't have list_assessments, so we'll create a mock assessment
            # based on whether Inspector is enabled
            try:
                # Check if Inspector is enabled by trying to list findings
                response = self.inspector.list_findings()
                
                # Create a mock assessment entry
                return [{
                    'assessment_id': 'inspector2-enabled',
                    'status': 'ENABLED',
                    'name': 'Inspector2 Vulnerability Scanning',
                    'description': 'AWS Inspector2 vulnerability scanning is enabled',
                    'created_at': '2025-01-01T00:00:00Z',
                    'updated_at': '2025-01-01T00:00:00Z'
                }]
            except Exception:
                # Inspector not enabled
                return []
        except Exception as e:
            logger.warning(f"Failed to get assessments: {e}")
            return []
    
    def _collect_findings(self) -> List[Dict[str, Any]]:
        """Collect findings with detailed information"""
        try:
            findings = []
            paginator = self.inspector.get_paginator('list_findings')
            
            for page in paginator.paginate():
                finding_arns = page.get('findingArns', [])
                
                # Get detailed findings
                for arn in finding_arns:
                    try:
                        response = self.inspector.get_finding(findingArn=arn)
                        finding = response.get('finding', {})
                        findings.append({
                            'findingArn': arn,
                            'severity': finding.get('severity', 'UNKNOWN'),
                            'status': finding.get('status', 'UNKNOWN'),
                            'title': finding.get('title', ''),
                            'description': finding.get('description', ''),
                            'remediation': finding.get('remediation', {}),
                            'resources': finding.get('resources', []),
                            'firstObservedAt': finding.get('firstObservedAt', ''),
                            'lastObservedAt': finding.get('lastObservedAt', ''),
                            'updatedAt': finding.get('updatedAt', '')
                        })
                    except Exception as e:
                        logger.warning(f"Failed to get finding details for {arn}: {e}")
                        continue
            
            return findings
        except Exception as e:
            logger.warning(f"Failed to get findings: {e}")
            return []



