"""
Registry Loader - Loads and queries control registry for event processing
"""
import yaml
from typing import Dict, Any, List, Optional
import logging

logger = logging.getLogger(__name__)

class RegistryLoader:
    def __init__(self, registry_path: str):
        self.registry_path = registry_path
        self.registry = self._load_registry()
        self._build_index()
    
    def _load_registry(self) -> Dict[str, Any]:
        """Load registry from YAML file"""
        try:
            with open(self.registry_path, 'r') as f:
                return yaml.safe_load(f)
        except Exception as e:
            logger.error(f"Failed to load registry: {e}")
            return {'controls': []}
    
    def _build_index(self):
        """Build index for fast lookups"""
        self.resource_type_index = {}
        self.control_index = {}
        
        for control in self.registry.get('controls', []):
            control_id = control.get('id')
            resource_types = control.get('resource_types', [])
            
            # Index by resource type
            for resource_type in resource_types:
                if resource_type not in self.resource_type_index:
                    self.resource_type_index[resource_type] = []
                self.resource_type_index[resource_type].append(control)
            
            # Index by control ID
            if control_id:
                self.control_index[control_id] = control
    
    def get_controls_for_resource_type(self, resource_type: str) -> List[Dict[str, Any]]:
        """Get all controls that apply to a resource type"""
        return self.resource_type_index.get(resource_type, [])
    
    def get_control_by_id(self, control_id: str) -> Optional[Dict[str, Any]]:
        """Get control by ID"""
        return self.control_index.get(control_id)
    
    def get_all_controls(self) -> List[Dict[str, Any]]:
        """Get all controls"""
        return self.registry.get('controls', [])
    
    def get_controls_by_live_source(self, live_source: str) -> List[Dict[str, Any]]:
        """Get controls that use a specific live source"""
        controls = []
        for control in self.registry.get('controls', []):
            live_sources = control.get('live_sources', [])
            if live_source in live_sources:
                controls.append(control)
        return controls
    
    def get_controls_by_automation_path(self, automation_path: str) -> List[Dict[str, Any]]:
        """Get controls by automation path (Native, Custom, Mixed)"""
        controls = []
        for control in self.registry.get('controls', []):
            if control.get('automation_path') == automation_path:
                controls.append(control)
        return controls
    
    def get_resource_types(self) -> List[str]:
        """Get all resource types in registry"""
        return list(self.resource_type_index.keys())
    
    def get_live_sources(self) -> List[str]:
        """Get all live sources used in registry"""
        sources = set()
        for control in self.registry.get('controls', []):
            sources.update(control.get('live_sources', []))
        return list(sources)
    
    def reload(self):
        """Reload registry from file"""
        self.registry = self._load_registry()
        self._build_index()

# Global registry instance
_registry_loader = None

def get_registry_loader(registry_path: str) -> RegistryLoader:
    """Get or create registry loader instance"""
    global _registry_loader
    if _registry_loader is None or _registry_loader.registry_path != registry_path:
        _registry_loader = RegistryLoader(registry_path)
    return _registry_loader

def controls_for_resource(resource_type: str, registry: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
    """
    Get controls for a resource type
    
    Args:
        resource_type: AWS resource type
        registry: Optional registry dict (if not provided, uses global loader)
        
    Returns:
        List of controls that apply to the resource type
    """
    if registry:
        # Use provided registry
        controls = []
        for control in registry.get('controls', []):
            resource_types = control.get('resource_types', [])
            if resource_type in resource_types:
                controls.append(control)
        return controls
    else:
        # Use global loader
        loader = get_registry_loader('registry/registry.yaml')
        return loader.get_controls_for_resource_type(resource_type)

def get_control_by_id(control_id: str, registry: Optional[Dict[str, Any]] = None) -> Optional[Dict[str, Any]]:
    """
    Get control by ID
    
    Args:
        control_id: Control ID
        registry: Optional registry dict
        
    Returns:
        Control dict or None
    """
    if registry:
        for control in registry.get('controls', []):
            if control.get('id') == control_id:
                return control
        return None
    else:
        loader = get_registry_loader('registry/registry.yaml')
        return loader.get_control_by_id(control_id)

