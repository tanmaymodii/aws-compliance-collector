"""
CloudTrail Collector - Gathers CloudTrail-related evidence for compliance checks
"""
import boto3
import json
from datetime import datetime
from typing import Dict, Any, Optional
import logging

logger = logging.getLogger(__name__)

class CloudTrailCollector:
    def __init__(self, session: boto3.Session):
        self.cloudtrail = session.client('cloudtrail')
        self.config = session.client('config')
        
    def collect_trails(self) -> Dict[str, Any]:
        """Collect CloudTrail trails with configuration information"""
        try:
            trails = []
            response = self.cloudtrail.describe_trails()
            
            for trail in response.get('trailList', []):
                trail_data = {
                    "Name": trail['Name'],
                    "S3BucketName": trail.get('S3BucketName'),
                    "S3KeyPrefix": trail.get('S3KeyPrefix'),
                    "SnsTopicName": trail.get('SnsTopicName'),
                    "SnsTopicARN": trail.get('SnsTopicARN'),
                    "IncludeGlobalServiceEvents": trail.get('IncludeGlobalServiceEvents', False),
                    "IsMultiRegionTrail": trail.get('IsMultiRegionTrail', False),
                    "HomeRegion": trail.get('HomeRegion'),
                    "TrailARN": trail.get('TrailARN'),
                    "LogFileValidationEnabled": trail.get('LogFileValidationEnabled', False),
                    "CloudWatchLogsLogGroupArn": trail.get('CloudWatchLogsLogGroupArn'),
                    "CloudWatchLogsRoleArn": trail.get('CloudWatchLogsRoleArn'),
                    "KmsKeyId": trail.get('KmsKeyId'),
                    "HasCustomEventSelectors": trail.get('HasCustomEventSelectors', False),
                    "HasInsightSelectors": trail.get('HasInsightSelectors', False),
                    "IsOrganizationTrail": trail.get('IsOrganizationTrail', False)
                }
                
                # Get event selectors
                try:
                    selectors_response = self.cloudtrail.get_event_selectors(TrailName=trail['Name'])
                    trail_data["EventSelectors"] = selectors_response.get('EventSelectors', [])
                    trail_data["AdvancedEventSelectors"] = selectors_response.get('AdvancedEventSelectors', [])
                except Exception as e:
                    logger.warning(f"Failed to get event selectors for trail {trail['Name']}: {e}")
                    trail_data["EventSelectors"] = []
                    trail_data["AdvancedEventSelectors"] = []
                
                # Check if data events are enabled
                data_events_enabled = False
                for selector in trail_data.get("EventSelectors", []):
                    if selector.get('DataResources'):
                        data_events_enabled = True
                        break
                for selector in trail_data.get("AdvancedEventSelectors", []):
                    if selector.get('FieldSelectors'):
                        data_events_enabled = True
                        break
                trail_data["DataEventsEnabled"] = data_events_enabled
                
                trails.append(trail_data)
            
            return {
                "trails": trails,
                "timestamp": datetime.utcnow().isoformat(),
                "region": self.cloudtrail.meta.region_name
            }
        except Exception as e:
            logger.error(f"Failed to collect CloudTrail trails: {e}")
            return {"error": str(e), "timestamp": datetime.utcnow().isoformat()}
    
    def collect_all(self) -> Dict[str, Any]:
        """Collect all CloudTrail evidence"""
        return {
            "cloudtrail": self.collect_trails()
        }

