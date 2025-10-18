"""
SecurityHub Collector - Gathers SecurityHub-related evidence for compliance checks
"""
import boto3
import json
from datetime import datetime
from typing import Dict, Any, Optional
import logging

logger = logging.getLogger(__name__)

class SecurityHubCollector:
    def __init__(self, session: boto3.Session):
        self.securityhub = session.client('securityhub')
        self.config = session.client('config')
        
    def collect_hubs(self) -> Dict[str, Any]:
        """Collect SecurityHub configuration and status"""
        try:
            hubs = []
            
            # Get SecurityHub configuration
            try:
                response = self.securityhub.describe_hub()
                hub_data = {
                    "HubArn": response.get('HubArn'),
                    "SubscribedAt": response.get('SubscribedAt', ''),
                    "AutoEnableControls": response.get('AutoEnableControls', False),
                    "ControlFindingGenerator": response.get('ControlFindingGenerator', 'STANDARD_CONTROL'),
                    "Enabled": True
                }
                hubs.append(hub_data)
            except Exception as e:
                logger.warning(f"Failed to get SecurityHub configuration: {e}")
                # Try to get enabled standards
                try:
                    standards_response = self.securityhub.get_enabled_standards()
                    if standards_response.get('StandardsSubscriptions'):
                        hub_data = {
                            "Enabled": True,
                            "StandardsSubscriptions": standards_response['StandardsSubscriptions'],
                            "error": "Could not get hub details"
                        }
                        hubs.append(hub_data)
                    else:
                        hub_data = {
                            "Enabled": False,
                            "error": str(e)
                        }
                        hubs.append(hub_data)
                except Exception as e2:
                    logger.warning(f"Failed to get enabled standards: {e2}")
                    hub_data = {
                        "Enabled": False,
                        "error": str(e)
                    }
                    hubs.append(hub_data)
            
            return {
                "hubs": hubs,
                "timestamp": datetime.utcnow().isoformat(),
                "region": self.securityhub.meta.region_name
            }
        except Exception as e:
            logger.error(f"Failed to collect SecurityHub data: {e}")
            return {"error": str(e), "timestamp": datetime.utcnow().isoformat()}
    
    def collect_findings(self) -> Dict[str, Any]:
        """Collect recent SecurityHub findings"""
        try:
            findings = []
            paginator = self.securityhub.get_paginator('get_findings')
            
            # Get findings from last 7 days
            start_time = datetime.utcnow().replace(hour=0, minute=0, second=0, microsecond=0)
            filters = {
                'CreatedAt': [{
                    'Start': start_time.isoformat() + 'Z',
                    'End': datetime.utcnow().isoformat() + 'Z'
                }]
            }
            
            for page in paginator.paginate(Filters=filters):
                for finding in page.get('Findings', []):
                    finding_data = {
                        "Id": finding['Id'],
                        "ProductArn": finding['ProductArn'],
                        "GeneratorId": finding['GeneratorId'],
                        "AwsAccountId": finding['AwsAccountId'],
                        "Types": finding.get('Types', []),
                        "CreatedAt": finding['CreatedAt'],
                        "UpdatedAt": finding['UpdatedAt'],
                        "Severity": finding.get('Severity', {}),
                        "Title": finding.get('Title', ''),
                        "Description": finding.get('Description', ''),
                        "Remediation": finding.get('Remediation', {}),
                        "ProductFields": finding.get('ProductFields', {}),
                        "Resources": finding.get('Resources', []),
                        "Compliance": finding.get('Compliance', {}),
                        "WorkflowState": finding.get('WorkflowState', 'NEW'),
                        "Workflow": finding.get('Workflow', {}),
                        "RecordState": finding.get('RecordState', 'ACTIVE')
                    }
                    findings.append(finding_data)
            
            return {
                "findings": findings,
                "timestamp": datetime.utcnow().isoformat(),
                "region": self.securityhub.meta.region_name
            }
        except Exception as e:
            logger.error(f"Failed to collect SecurityHub findings: {e}")
            return {"error": str(e), "timestamp": datetime.utcnow().isoformat()}
    
    def collect_all(self) -> Dict[str, Any]:
        """Collect all SecurityHub evidence"""
        return {
            "securityhub": {
                **self.collect_hubs(),
                **self.collect_findings()
            }
        }

