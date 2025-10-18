"""
Evidence Viewer - UI for viewing and comparing evidence
"""
import json
import logging
from datetime import datetime, timezone
from typing import Dict, Any, List, Optional
import difflib

logger = logging.getLogger(__name__)

class EvidenceViewer:
    def __init__(self, evidence_storage):
        self.evidence_storage = evidence_storage
    
    def get_evidence_for_control(self, control_id: str, limit: int = 10) -> Dict[str, Any]:
        """Get evidence files for a specific control"""
        try:
            evidence_files = self.evidence_storage.list_evidence(control_id)
            
            # Sort by timestamp (newest first)
            evidence_files.sort(key=lambda x: x['last_modified'], reverse=True)
            
            # Limit results
            evidence_files = evidence_files[:limit]
            
            # Get detailed information for each file
            detailed_evidence = []
            for file_info in evidence_files:
                try:
                    evidence_data = self.evidence_storage.read_evidence(file_info['key'])
                    if evidence_data:
                        detailed_evidence.append({
                            'file_info': file_info,
                            'evidence_data': evidence_data,
                            'metadata': evidence_data.get('metadata', {})
                        })
                except Exception as e:
                    logger.warning(f"Failed to read evidence {file_info['key']}: {e}")
                    continue
            
            return {
                'control_id': control_id,
                'total_files': len(evidence_files),
                'detailed_evidence': detailed_evidence,
                'timestamp': datetime.now(timezone.utc).isoformat()
            }
            
        except Exception as e:
            logger.error(f"Failed to get evidence for control {control_id}: {e}")
            return {'error': str(e)}
    
    def compare_evidence(self, key1: str, key2: str) -> Dict[str, Any]:
        """Compare two evidence files and show differences"""
        try:
            # Read both evidence files
            evidence1 = self.evidence_storage.read_evidence(key1)
            evidence2 = self.evidence_storage.read_evidence(key2)
            
            if not evidence1 or not evidence2:
                return {
                    'error': 'One or both evidence files could not be read',
                    'key1': key1,
                    'key2': key2
                }
            
            # Create JSON representations for comparison
            json1 = json.dumps(evidence1, indent=2, sort_keys=True)
            json2 = json.dumps(evidence2, indent=2, sort_keys=True)
            
            # Generate unified diff
            diff_lines = list(difflib.unified_diff(
                json1.splitlines(keepends=True),
                json2.splitlines(keepends=True),
                fromfile=f'Evidence 1 ({key1})',
                tofile=f'Evidence 2 ({key2})',
                lineterm=''
            ))
            
            # Generate HTML diff
            html_diff = difflib.HtmlDiff().make_file(
                json1.splitlines(),
                json2.splitlines(),
                fromdesc=f'Evidence 1 ({key1})',
                todesc=f'Evidence 2 ({key2})',
                context=True,
                numlines=3
            )
            
            # Calculate similarity
            similarity = difflib.SequenceMatcher(None, json1, json2).ratio()
            
            return {
                'key1': key1,
                'key2': key2,
                'similarity': similarity,
                'unified_diff': ''.join(diff_lines),
                'html_diff': html_diff,
                'evidence1_summary': self._summarize_evidence(evidence1),
                'evidence2_summary': self._summarize_evidence(evidence2),
                'timestamp': datetime.now(timezone.utc).isoformat()
            }
            
        except Exception as e:
            logger.error(f"Failed to compare evidence {key1} and {key2}: {e}")
            return {'error': str(e)}
    
    def _summarize_evidence(self, evidence: Dict[str, Any]) -> Dict[str, Any]:
        """Create a summary of evidence data"""
        try:
            metadata = evidence.get('metadata', {})
            evidence_data = evidence.get('evidence', {})
            
            return {
                'control_id': evidence.get('control_id'),
                'resource_type': evidence.get('resource_type'),
                'account_id': evidence.get('account_id'),
                'region': evidence.get('region'),
                'timestamp': evidence.get('timestamp'),
                'api_name': evidence.get('api_name'),
                'request_id': evidence.get('request_id'),
                'data_keys': list(evidence_data.keys()) if isinstance(evidence_data, dict) else [],
                'data_size': len(str(evidence_data))
            }
        except Exception as e:
            logger.warning(f"Failed to summarize evidence: {e}")
            return {'error': str(e)}
    
    def get_evidence_timeline(self, control_id: str, resource_arn: str = None) -> Dict[str, Any]:
        """Get a timeline of evidence changes for a control"""
        try:
            evidence_files = self.evidence_storage.list_evidence(control_id)
            
            # Filter by resource ARN if provided
            if resource_arn:
                filtered_files = []
                for file_info in evidence_files:
                    try:
                        evidence_data = self.evidence_storage.read_evidence(file_info['key'])
                        if evidence_data and evidence_data.get('resource_arn') == resource_arn:
                            filtered_files.append(file_info)
                    except Exception as e:
                        logger.warning(f"Failed to read evidence {file_info['key']}: {e}")
                        continue
                evidence_files = filtered_files
            
            # Sort by timestamp
            evidence_files.sort(key=lambda x: x['last_modified'])
            
            # Create timeline
            timeline = []
            for i, file_info in enumerate(evidence_files):
                try:
                    evidence_data = self.evidence_storage.read_evidence(file_info['key'])
                    if evidence_data:
                        timeline_entry = {
                            'index': i,
                            'timestamp': file_info['last_modified'].isoformat(),
                            'key': file_info['key'],
                            'size': file_info['size'],
                            'summary': self._summarize_evidence(evidence_data)
                        }
                        
                        # Add change detection if not first entry
                        if i > 0:
                            prev_evidence = self.evidence_storage.read_evidence(evidence_files[i-1]['key'])
                            if prev_evidence:
                                changes = self._detect_changes(prev_evidence, evidence_data)
                                timeline_entry['changes'] = changes
                        
                        timeline.append(timeline_entry)
                        
                except Exception as e:
                    logger.warning(f"Failed to process evidence {file_info['key']}: {e}")
                    continue
            
            return {
                'control_id': control_id,
                'resource_arn': resource_arn,
                'timeline': timeline,
                'total_entries': len(timeline),
                'timestamp': datetime.now(timezone.utc).isoformat()
            }
            
        except Exception as e:
            logger.error(f"Failed to get evidence timeline for {control_id}: {e}")
            return {'error': str(e)}
    
    def _detect_changes(self, old_evidence: Dict[str, Any], new_evidence: Dict[str, Any]) -> Dict[str, Any]:
        """Detect changes between two evidence files"""
        try:
            old_data = old_evidence.get('evidence', {})
            new_data = new_evidence.get('evidence', {})
            
            changes = {
                'added_keys': [],
                'removed_keys': [],
                'modified_keys': [],
                'unchanged_keys': []
            }
            
            # Get all keys from both datasets
            all_keys = set(old_data.keys()) | set(new_data.keys())
            
            for key in all_keys:
                if key not in old_data:
                    changes['added_keys'].append(key)
                elif key not in new_data:
                    changes['removed_keys'].append(key)
                elif old_data[key] != new_data[key]:
                    changes['modified_keys'].append({
                        'key': key,
                        'old_value': old_data[key],
                        'new_value': new_data[key]
                    })
                else:
                    changes['unchanged_keys'].append(key)
            
            return changes
            
        except Exception as e:
            logger.warning(f"Failed to detect changes: {e}")
            return {'error': str(e)}
    
    def export_evidence_bundle(self, control_id: str, output_format: str = 'json') -> Dict[str, Any]:
        """Export a bundle of evidence for a control"""
        try:
            evidence_files = self.evidence_storage.list_evidence(control_id)
            
            bundle = {
                'control_id': control_id,
                'export_timestamp': datetime.now(timezone.utc).isoformat(),
                'total_files': len(evidence_files),
                'files': []
            }
            
            for file_info in evidence_files:
                try:
                    evidence_data = self.evidence_storage.read_evidence(file_info['key'])
                    if evidence_data:
                        bundle['files'].append({
                            'key': file_info['key'],
                            'metadata': {
                                'control_id': evidence_data.get('control_id'),
                                'resource_type': evidence_data.get('resource_type'),
                                'account_id': evidence_data.get('account_id'),
                                'region': evidence_data.get('region'),
                                'timestamp': evidence_data.get('timestamp'),
                                'api_name': evidence_data.get('api_name'),
                                'request_id': evidence_data.get('request_id')
                            },
                            'evidence': evidence_data.get('evidence', {}),
                            'file_info': {
                                'size': file_info['size'],
                                'last_modified': file_info['last_modified'].isoformat()
                            }
                        })
                except Exception as e:
                    logger.warning(f"Failed to include evidence {file_info['key']}: {e}")
                    continue
            
            if output_format == 'json':
                return bundle
            else:
                return {'error': f'Unsupported output format: {output_format}'}
            
        except Exception as e:
            logger.error(f"Failed to export evidence bundle for {control_id}: {e}")
            return {'error': str(e)}
    
    def verify_evidence_integrity(self, control_id: str = None) -> Dict[str, Any]:
        """Verify integrity of evidence files"""
        try:
            evidence_files = self.evidence_storage.list_evidence(control_id)
            
            verification_results = {
                'control_id': control_id,
                'total_files': len(evidence_files),
                'verified_files': 0,
                'failed_files': 0,
                'results': [],
                'timestamp': datetime.now(timezone.utc).isoformat()
            }
            
            for file_info in evidence_files:
                try:
                    result = self.evidence_storage.verify_evidence_integrity(file_info['key'])
                    verification_results['results'].append(result)
                    
                    if result['integrity_verified']:
                        verification_results['verified_files'] += 1
                    else:
                        verification_results['failed_files'] += 1
                        
                except Exception as e:
                    logger.warning(f"Failed to verify {file_info['key']}: {e}")
                    verification_results['results'].append({
                        'key': file_info['key'],
                        'integrity_verified': False,
                        'error': str(e)
                    })
                    verification_results['failed_files'] += 1
            
            return verification_results
            
        except Exception as e:
            logger.error(f"Failed to verify evidence integrity: {e}")
            return {'error': str(e)}

