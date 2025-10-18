"""
Idempotency Manager - Handles request deduplication and idempotency
"""
import hashlib
import json
import logging
from datetime import datetime, timezone, timedelta
from typing import Dict, Any, Optional, Set
import threading
from collections import defaultdict

logger = logging.getLogger(__name__)

class IdempotencyManager:
    def __init__(self, ttl_seconds: int = 3600, max_cache_size: int = 10000):
        self.ttl_seconds = ttl_seconds
        self.max_cache_size = max_cache_size
        
        # Cache for processed events
        self.processed_events: Dict[str, Dict[str, Any]] = {}
        
        # Cache for resource versions
        self.resource_versions: Dict[str, str] = {}
        
        # Metrics
        self.metrics = {
            'total_events': 0,
            'duplicate_events': 0,
            'unique_events': 0,
            'cache_hits': 0,
            'cache_misses': 0,
            'cache_evictions': 0
        }
        
        self._lock = threading.Lock()
    
    def generate_event_id(self, event: Dict[str, Any]) -> str:
        """Generate a unique ID for an event"""
        try:
            # Create a canonical representation of the event
            canonical_event = self._canonicalize_event(event)
            
            # Generate hash
            event_str = json.dumps(canonical_event, sort_keys=True, separators=(',', ':'))
            event_hash = hashlib.sha256(event_str.encode('utf-8')).hexdigest()
            
            return event_hash
            
        except Exception as e:
            logger.error(f"Failed to generate event ID: {e}")
            # Fallback to timestamp-based ID
            return f"fallback_{int(datetime.now(timezone.utc).timestamp())}"
    
    def _canonicalize_event(self, event: Dict[str, Any]) -> Dict[str, Any]:
        """Create a canonical representation of an event for deduplication"""
        try:
            # Extract key fields for deduplication
            canonical = {
                'source': event.get('source'),
                'detail_type': event.get('detail-type'),
                'account': event.get('account'),
                'region': event.get('region'),
                'time': event.get('time'),
                'id': event.get('id')
            }
            
            # Add resource-specific fields
            detail = event.get('detail', {})
            if 'configurationItem' in detail:
                config_item = detail['configurationItem']
                canonical['resource_type'] = config_item.get('resourceType')
                canonical['resource_id'] = config_item.get('resourceId')
                canonical['configuration_item_capture_time'] = config_item.get('configurationItemCaptureTime')
            elif 'findings' in detail:
                findings = detail['findings']
                if findings:
                    finding = findings[0]
                    canonical['finding_id'] = finding.get('Id')
                    canonical['product_arn'] = finding.get('ProductArn')
            
            return canonical
            
        except Exception as e:
            logger.error(f"Failed to canonicalize event: {e}")
            return event
    
    def is_duplicate_event(self, event_id: str) -> bool:
        """Check if an event has already been processed"""
        with self._lock:
            self.metrics['total_events'] += 1
            
            if event_id in self.processed_events:
                self.metrics['duplicate_events'] += 1
                self.metrics['cache_hits'] += 1
                return True
            else:
                self.metrics['unique_events'] += 1
                self.metrics['cache_misses'] += 1
                return False
    
    def mark_event_processed(self, event_id: str, result: Dict[str, Any] = None):
        """Mark an event as processed"""
        with self._lock:
            self.processed_events[event_id] = {
                'processed_at': datetime.now(timezone.utc).isoformat(),
                'result': result,
                'expires_at': (datetime.now(timezone.utc) + timedelta(seconds=self.ttl_seconds)).isoformat()
            }
            
            # Clean up old entries if cache is too large
            self._cleanup_cache()
    
    def get_event_result(self, event_id: str) -> Optional[Dict[str, Any]]:
        """Get the result of a previously processed event"""
        with self._lock:
            if event_id in self.processed_events:
                entry = self.processed_events[event_id]
                
                # Check if entry has expired
                expires_at = datetime.fromisoformat(entry['expires_at'].replace('Z', '+00:00'))
                if datetime.now(timezone.utc) < expires_at:
                    return entry['result']
                else:
                    # Remove expired entry
                    del self.processed_events[event_id]
            
            return None
    
    def generate_resource_version(self, resource_data: Dict[str, Any]) -> str:
        """Generate a version hash for resource data"""
        try:
            # Create a canonical representation of the resource
            canonical_resource = self._canonicalize_resource(resource_data)
            
            # Generate hash
            resource_str = json.dumps(canonical_resource, sort_keys=True, separators=(',', ':'))
            version_hash = hashlib.sha256(resource_str.encode('utf-8')).hexdigest()
            
            return version_hash
            
        except Exception as e:
            logger.error(f"Failed to generate resource version: {e}")
            return f"fallback_{int(datetime.now(timezone.utc).timestamp())}"
    
    def _canonicalize_resource(self, resource_data: Dict[str, Any]) -> Dict[str, Any]:
        """Create a canonical representation of resource data"""
        try:
            # Extract key fields that indicate changes
            canonical = {}
            
            # Common fields
            for field in ['Arn', 'Name', 'Id', 'Status', 'State', 'Configuration']:
                if field in resource_data:
                    canonical[field] = resource_data[field]
            
            # Resource-specific fields
            if 'Tags' in resource_data:
                canonical['Tags'] = sorted(resource_data['Tags'], key=lambda x: x.get('Key', ''))
            
            if 'Configuration' in resource_data:
                config = resource_data['Configuration']
                # Include only fields that matter for change detection
                important_config_fields = [
                    'Enabled', 'Status', 'State', 'Type', 'Version', 'Description',
                    'Policy', 'Rules', 'Settings', 'Properties'
                ]
                for field in important_config_fields:
                    if field in config:
                        canonical[f'Config_{field}'] = config[field]
            
            return canonical
            
        except Exception as e:
            logger.error(f"Failed to canonicalize resource: {e}")
            return resource_data
    
    def has_resource_changed(self, resource_arn: str, new_version: str) -> bool:
        """Check if a resource has changed since last seen"""
        with self._lock:
            old_version = self.resource_versions.get(resource_arn)
            
            if old_version is None:
                # First time seeing this resource
                self.resource_versions[resource_arn] = new_version
                return True
            elif old_version != new_version:
                # Resource has changed
                self.resource_versions[resource_arn] = new_version
                return True
            else:
                # Resource unchanged
                return False
    
    def _cleanup_cache(self):
        """Clean up expired entries from cache"""
        now = datetime.now(timezone.utc)
        expired_keys = []
        
        for event_id, entry in self.processed_events.items():
            expires_at = datetime.fromisoformat(entry['expires_at'].replace('Z', '+00:00'))
            if now >= expires_at:
                expired_keys.append(event_id)
        
        for key in expired_keys:
            del self.processed_events[key]
            self.metrics['cache_evictions'] += 1
        
        # If still too large, remove oldest entries
        if len(self.processed_events) > self.max_cache_size:
            sorted_entries = sorted(
                self.processed_events.items(),
                key=lambda x: x[1]['processed_at']
            )
            
            entries_to_remove = len(self.processed_events) - self.max_cache_size
            for i in range(entries_to_remove):
                key = sorted_entries[i][0]
                del self.processed_events[key]
                self.metrics['cache_evictions'] += 1
    
    def get_metrics(self) -> Dict[str, Any]:
        """Get idempotency metrics"""
        with self._lock:
            return {
                'metrics': self.metrics.copy(),
                'cache_size': len(self.processed_events),
                'resource_versions_tracked': len(self.resource_versions),
                'duplicate_rate': (
                    self.metrics['duplicate_events'] / max(1, self.metrics['total_events'])
                ),
                'cache_hit_rate': (
                    self.metrics['cache_hits'] / max(1, self.metrics['total_events'])
                ),
                'timestamp': datetime.now(timezone.utc).isoformat()
            }
    
    def clear_cache(self):
        """Clear all cached data"""
        with self._lock:
            self.processed_events.clear()
            self.resource_versions.clear()
            logger.info("Idempotency cache cleared")
    
    def is_event_recent(self, event_id: str, max_age_seconds: int = 300) -> bool:
        """Check if an event was processed recently"""
        with self._lock:
            if event_id not in self.processed_events:
                return False
            
            entry = self.processed_events[event_id]
            processed_at = datetime.fromisoformat(entry['processed_at'].replace('Z', '+00:00'))
            age = (datetime.now(timezone.utc) - processed_at).total_seconds()
            
            return age <= max_age_seconds

