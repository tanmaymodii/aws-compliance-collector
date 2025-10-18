"""
Route53 Collector - Collects DNS and DNSSEC data
"""
import boto3
import logging
from datetime import datetime, timezone
from typing import Dict, Any, List

logger = logging.getLogger(__name__)

class Route53Collector:
    def __init__(self, session: boto3.Session):
        self.session = session
        self.route53 = session.client('route53')
    
    def collect_all(self) -> Dict[str, Any]:
        """Collect all Route53 data"""
        try:
            return {
                'route53': {
                    'hosted_zones': self._collect_hosted_zones(),
                    'dnssec_status': self._collect_dnssec_status(),
                    'resource_record_sets': self._collect_resource_record_sets()
                }
            }
        except Exception as e:
            logger.error(f"Failed to collect Route53 data: {e}")
            return {'route53': {'error': str(e)}}
    
    def _collect_hosted_zones(self) -> List[Dict[str, Any]]:
        """Collect all hosted zones"""
        try:
            paginator = self.route53.get_paginator('list_hosted_zones')
            hosted_zones = []
            
            for page in paginator.paginate():
                for zone in page.get('HostedZones', []):
                    hosted_zones.append({
                        'Id': zone.get('Id'),
                        'Name': zone.get('Name'),
                        'CallerReference': zone.get('CallerReference'),
                        'Config': zone.get('Config', {}),
                        'ResourceRecordSetCount': zone.get('ResourceRecordSetCount', 0),
                        'IsPrivateZone': zone.get('Config', {}).get('PrivateZone', False)
                    })
            
            return hosted_zones
        except Exception as e:
            logger.error(f"Failed to collect hosted zones: {e}")
            return []
    
    def _collect_dnssec_status(self) -> List[Dict[str, Any]]:
        """Collect DNSSEC status for all hosted zones"""
        try:
            hosted_zones = self._collect_hosted_zones()
            dnssec_status = []
            
            for zone in hosted_zones:
                zone_id = zone['Id'].split('/')[-1]  # Extract zone ID from full ARN
                
                try:
                    # Get DNSSEC status
                    response = self.route53.get_dnssec(Id=zone_id)
                    dnssec_info = response.get('Status', {})
                    
                    dnssec_status.append({
                        'zone_id': zone_id,
                        'zone_name': zone['Name'],
                        'is_private': zone['IsPrivateZone'],
                        'dnssec_enabled': dnssec_info.get('ServeSignature') == 'ENABLED',
                        'dnssec_status': dnssec_info.get('ServeSignature'),
                        'key_signing_keys': dnssec_info.get('KeySigningKeys', []),
                        'dnssec_records': dnssec_info.get('DnssecRecords', [])
                    })
                    
                except self.route53.exceptions.DNSSECNotFound:
                    # DNSSEC not configured
                    dnssec_status.append({
                        'zone_id': zone_id,
                        'zone_name': zone['Name'],
                        'is_private': zone['IsPrivateZone'],
                        'dnssec_enabled': False,
                        'dnssec_status': 'DISABLED',
                        'key_signing_keys': [],
                        'dnssec_records': []
                    })
                except Exception as e:
                    logger.warning(f"Failed to get DNSSEC status for zone {zone_id}: {e}")
                    dnssec_status.append({
                        'zone_id': zone_id,
                        'zone_name': zone['Name'],
                        'is_private': zone['IsPrivateZone'],
                        'dnssec_enabled': False,
                        'dnssec_status': 'UNKNOWN',
                        'error': str(e),
                        'key_signing_keys': [],
                        'dnssec_records': []
                    })
            
            return dnssec_status
        except Exception as e:
            logger.error(f"Failed to collect DNSSEC status: {e}")
            return []
    
    def _collect_resource_record_sets(self) -> List[Dict[str, Any]]:
        """Collect resource record sets for all hosted zones"""
        try:
            hosted_zones = self._collect_hosted_zones()
            all_records = []
            
            for zone in hosted_zones[:5]:  # Limit to first 5 zones to avoid timeout
                zone_id = zone['Id'].split('/')[-1]
                
                try:
                    paginator = self.route53.get_paginator('list_resource_record_sets')
                    for page in paginator.paginate(HostedZoneId=zone_id):
                        for record in page.get('ResourceRecordSets', []):
                            all_records.append({
                                'zone_id': zone_id,
                                'zone_name': zone['Name'],
                                'name': record.get('Name'),
                                'type': record.get('Type'),
                                'ttl': record.get('TTL'),
                                'resource_records': record.get('ResourceRecords', []),
                                'alias_target': record.get('AliasTarget', {}),
                                'traffic_policy_id': record.get('TrafficPolicyInstanceId')
                            })
                except Exception as e:
                    logger.warning(f"Failed to collect records for zone {zone_id}: {e}")
                    continue
            
            return all_records
        except Exception as e:
            logger.error(f"Failed to collect resource record sets: {e}")
            return []
    
    def check_dnssec_compliance(self, zone_id: str) -> Dict[str, Any]:
        """Check DNSSEC compliance for a specific hosted zone"""
        try:
            # Get zone info
            zone_response = self.route53.get_hosted_zone(Id=zone_id)
            zone = zone_response.get('HostedZone', {})
            is_private = zone.get('Config', {}).get('PrivateZone', False)
            
            if is_private:
                return {
                    'zone_id': zone_id,
                    'zone_name': zone.get('Name'),
                    'is_private': True,
                    'compliance_status': 'N/A',
                    'reason': 'Private zones are not subject to DNSSEC requirements',
                    'dnssec_enabled': False
                }
            
            # Check DNSSEC status
            try:
                dnssec_response = self.route53.get_dnssec(Id=zone_id)
                dnssec_status = dnssec_response.get('Status', {})
                
                dnssec_enabled = dnssec_status.get('ServeSignature') == 'ENABLED'
                has_ksk = len(dnssec_status.get('KeySigningKeys', [])) > 0
                has_dnssec_records = len(dnssec_status.get('DnssecRecords', [])) > 0
                
                if dnssec_enabled and has_ksk and has_dnssec_records:
                    return {
                        'zone_id': zone_id,
                        'zone_name': zone.get('Name'),
                        'is_private': False,
                        'compliance_status': 'PASS',
                        'reason': 'DNSSEC is enabled with KSK and DS records',
                        'dnssec_enabled': True,
                        'key_signing_keys': dnssec_status.get('KeySigningKeys', []),
                        'dnssec_records': dnssec_status.get('DnssecRecords', [])
                    }
                else:
                    return {
                        'zone_id': zone_id,
                        'zone_name': zone.get('Name'),
                        'is_private': False,
                        'compliance_status': 'FAIL',
                        'reason': f'DNSSEC not properly configured: enabled={dnssec_enabled}, ksk={has_ksk}, records={has_dnssec_records}',
                        'dnssec_enabled': dnssec_enabled,
                        'key_signing_keys': dnssec_status.get('KeySigningKeys', []),
                        'dnssec_records': dnssec_status.get('DnssecRecords', [])
                    }
                    
            except self.route53.exceptions.DNSSECNotFound:
                return {
                    'zone_id': zone_id,
                    'zone_name': zone.get('Name'),
                    'is_private': False,
                    'compliance_status': 'FAIL',
                    'reason': 'DNSSEC is not configured for this public zone',
                    'dnssec_enabled': False,
                    'key_signing_keys': [],
                    'dnssec_records': []
                }
                
        except Exception as e:
            logger.error(f"Failed to check DNSSEC compliance for zone {zone_id}: {e}")
            return {
                'zone_id': zone_id,
                'compliance_status': 'UNKNOWN',
                'reason': f'Error checking DNSSEC: {str(e)}',
                'dnssec_enabled': False
            }
    
    def get_ds_records(self, zone_id: str) -> List[Dict[str, Any]]:
        """Get DS records for a hosted zone"""
        try:
            dnssec_response = self.route53.get_dnssec(Id=zone_id)
            dnssec_records = dnssec_response.get('Status', {}).get('DnssecRecords', [])
            
            ds_records = []
            for record in dnssec_records:
                if record.get('Type') == 'DS':
                    ds_records.append({
                        'name': record.get('Name'),
                        'type': record.get('Type'),
                        'ttl': record.get('TTL'),
                        'value': record.get('Value')
                    })
            
            return ds_records
        except Exception as e:
            logger.error(f"Failed to get DS records for zone {zone_id}: {e}")
            return []

