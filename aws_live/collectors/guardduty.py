"""
GuardDuty Collector - Gathers GuardDuty-related evidence for compliance checks
"""
import boto3
import json
from datetime import datetime
from typing import Dict, Any, Optional
import logging

logger = logging.getLogger(__name__)

class GuardDutyCollector:
    def __init__(self, session: boto3.Session):
        self.guardduty = session.client('guardduty')
        self.config = session.client('config')
        
    def collect_detectors(self) -> Dict[str, Any]:
        """Collect GuardDuty detectors and their configuration"""
        try:
            detectors = []
            response = self.guardduty.list_detectors()
            
            for detector_id in response.get('DetectorIds', []):
                try:
                    # Get detector details
                    detector_response = self.guardduty.get_detector(DetectorId=detector_id)
                    detector_data = {
                        "DetectorId": detector_id,
                        "CreatedAt": detector_response.get('CreatedAt', ''),
                        "UpdatedAt": detector_response.get('UpdatedAt', ''),
                        "Status": detector_response.get('Status', 'DISABLED'),
                        "ServiceRole": detector_response.get('ServiceRole'),
                        "FindingPublishingFrequency": detector_response.get('FindingPublishingFrequency', 'SIX_HOURS'),
                        "DataSources": detector_response.get('DataSources', {}),
                        "Tags": detector_response.get('Tags', {})
                    }
                    
                    # Get findings count
                    try:
                        findings_response = self.guardduty.list_findings(
                            DetectorId=detector_id,
                            MaxResults=1
                        )
                        detector_data["FindingsCount"] = len(findings_response.get('FindingIds', []))
                    except Exception as e:
                        logger.warning(f"Failed to get findings count for detector {detector_id}: {e}")
                        detector_data["FindingsCount"] = 0
                    
                    detectors.append(detector_data)
                    
                except Exception as e:
                    logger.warning(f"Failed to get details for detector {detector_id}: {e}")
                    detectors.append({
                        "DetectorId": detector_id,
                        "Status": "UNKNOWN",
                        "error": str(e)
                    })
            
            return {
                "detectors": detectors,
                "timestamp": datetime.utcnow().isoformat(),
                "region": self.guardduty.meta.region_name
            }
        except Exception as e:
            logger.error(f"Failed to collect GuardDuty detectors: {e}")
            return {"error": str(e), "timestamp": datetime.utcnow().isoformat()}
    
    def collect_findings(self) -> Dict[str, Any]:
        """Collect recent GuardDuty findings"""
        try:
            findings = []
            response = self.guardduty.list_detectors()
            
            for detector_id in response.get('DetectorIds', []):
                try:
                    # Get findings from last 7 days
                    start_time = datetime.utcnow().replace(hour=0, minute=0, second=0, microsecond=0)
                    findings_response = self.guardduty.list_findings(
                        DetectorId=detector_id,
                        FindingCriteria={
                            'Criterion': {
                                'createdAt': {
                                    'Gte': start_time.isoformat() + 'Z'
                                }
                            }
                        },
                        MaxResults=100
                    )
                    
                    for finding_id in findings_response.get('FindingIds', []):
                        try:
                            finding_response = self.guardduty.get_findings(
                                DetectorId=detector_id,
                                FindingIds=[finding_id]
                            )
                            
                            for finding in finding_response.get('Findings', []):
                                finding_data = {
                                    "Id": finding['Id'],
                                    "DetectorId": detector_id,
                                    "AccountId": finding['AccountId'],
                                    "Region": finding['Region'],
                                    "CreatedAt": finding['CreatedAt'],
                                    "UpdatedAt": finding['UpdatedAt'],
                                    "Title": finding.get('Title', ''),
                                    "Description": finding.get('Description', ''),
                                    "Severity": finding.get('Severity', 0),
                                    "Type": finding.get('Type', ''),
                                    "Service": finding.get('Service', {}),
                                    "Resource": finding.get('Resource', {}),
                                    "SchemaVersion": finding.get('SchemaVersion', ''),
                                    "Confidence": finding.get('Confidence', 0),
                                    "ThreatListName": finding.get('ThreatListName', ''),
                                    "ThreatNames": finding.get('ThreatNames', []),
                                    "ThreatIntelIndicators": finding.get('ThreatIntelIndicators', []),
                                    "Evidence": finding.get('Evidence', {}),
                                    "ProcessedAt": finding.get('ProcessedAt', ''),
                                    "Archived": finding.get('Archived', False),
                                    "Count": finding.get('Count', 0)
                                }
                                findings.append(finding_data)
                                
                        except Exception as e:
                            logger.warning(f"Failed to get finding {finding_id}: {e}")
                            
                except Exception as e:
                    logger.warning(f"Failed to get findings for detector {detector_id}: {e}")
            
            return {
                "findings": findings,
                "timestamp": datetime.utcnow().isoformat(),
                "region": self.guardduty.meta.region_name
            }
        except Exception as e:
            logger.error(f"Failed to collect GuardDuty findings: {e}")
            return {"error": str(e), "timestamp": datetime.utcnow().isoformat()}
    
    def collect_all(self) -> Dict[str, Any]:
        """Collect all GuardDuty evidence"""
        return {
            "guardduty": {
                **self.collect_detectors(),
                **self.collect_findings()
            }
        }

