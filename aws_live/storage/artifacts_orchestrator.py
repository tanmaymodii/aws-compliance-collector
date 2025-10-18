"""
Artifacts Orchestrator - High-level interface for managing massive artifacts
Provides unified API for storage, retrieval, lifecycle management, and analytics
"""
import boto3
import logging
from datetime import datetime, timezone
from typing import Dict, Any, List, Optional, Iterator
import json
import os
from dataclasses import asdict

from .massive_artifacts_manager import MassiveArtifactsManager, ArtifactMetadata, StorageTier
from .artifact_lifecycle_manager import ArtifactLifecycleManager

logger = logging.getLogger(__name__)

class ArtifactsOrchestrator:
    """
    High-level orchestrator for managing massive artifacts with intelligent storage,
    lifecycle management, and cost optimization.
    """
    
    def __init__(self, session: boto3.Session, bucket_name: str, 
                 local_cache_dir: str = "/tmp/artifacts_cache",
                 max_cache_size_gb: int = 10):
        self.session = session
        self.bucket_name = bucket_name
        
        # Initialize managers
        self.artifacts_manager = MassiveArtifactsManager(
            session=session,
            bucket_name=bucket_name,
            local_cache_dir=local_cache_dir,
            max_cache_size_gb=max_cache_size_gb
        )
        
        self.lifecycle_manager = ArtifactLifecycleManager(
            session=session,
            bucket_name=bucket_name,
            metadata_db_path=self.artifacts_manager.metadata_db_path
        )
    
    def store_artifact(self, file_path: str, artifact_id: str = None,
                      tags: Dict[str, str] = None, 
                      force_tier: StorageTier = None,
                      enable_deduplication: bool = True) -> Dict[str, Any]:
        """
        Store a large artifact with intelligent tiering and optimization
        
        Args:
            file_path: Path to the artifact file
            artifact_id: Unique identifier (auto-generated if not provided)
            tags: Metadata tags for the artifact
            force_tier: Force specific storage tier
            enable_deduplication: Enable deduplication
            
        Returns:
            Dictionary with storage result and metadata
        """
        try:
            logger.info(f"Storing artifact: {file_path}")
            
            # Store the artifact
            metadata = self.artifacts_manager.store_artifact(
                file_path=file_path,
                artifact_id=artifact_id,
                tags=tags,
                force_tier=force_tier
            )
            
            # Convert metadata to dictionary
            result = {
                "success": True,
                "artifact_id": metadata.artifact_id,
                "storage_tier": metadata.storage_tier.value,
                "original_size": metadata.original_size,
                "compressed_size": metadata.compressed_size,
                "compression_ratio": metadata.compression_ratio,
                "s3_uri": f"s3://{self.bucket_name}/{metadata.s3_key}",
                "checksum": metadata.checksum,
                "created_at": metadata.created_at.isoformat(),
                "tags": metadata.tags,
                "storage_efficiency": {
                    "space_saved_gb": (metadata.original_size - metadata.compressed_size) / (1024**3),
                    "compression_percentage": (1 - metadata.compression_ratio) * 100
                }
            }
            
            logger.info(f"Artifact stored successfully: {metadata.artifact_id}")
            return result
            
        except Exception as e:
            logger.error(f"Failed to store artifact: {e}")
            return {
                "success": False,
                "error": str(e),
                "timestamp": datetime.now(timezone.utc).isoformat()
            }
    
    def retrieve_artifact(self, artifact_id: str, 
                         local_path: str = None,
                         stream: bool = False) -> Dict[str, Any]:
        """
        Retrieve an artifact with intelligent caching
        
        Args:
            artifact_id: Artifact identifier
            local_path: Local path to save the file
            stream: If True, return streaming iterator instead of file path
            
        Returns:
            Dictionary with retrieval result
        """
        try:
            logger.info(f"Retrieving artifact: {artifact_id}")
            
            if stream:
                # Return streaming iterator
                stream_iterator = self.artifacts_manager.stream_artifact(artifact_id)
                return {
                    "success": True,
                    "artifact_id": artifact_id,
                    "stream": stream_iterator,
                    "retrieval_type": "stream"
                }
            else:
                # Return file path
                file_path = self.artifacts_manager.retrieve_artifact(
                    artifact_id=artifact_id,
                    local_path=local_path
                )
                
                return {
                    "success": True,
                    "artifact_id": artifact_id,
                    "file_path": file_path,
                    "retrieval_type": "file"
                }
                
        except Exception as e:
            logger.error(f"Failed to retrieve artifact {artifact_id}: {e}")
            return {
                "success": False,
                "error": str(e),
                "artifact_id": artifact_id,
                "timestamp": datetime.now(timezone.utc).isoformat()
            }
    
    def query_artifacts(self, filters: Dict[str, Any] = None,
                       limit: int = 100, offset: int = 0) -> Dict[str, Any]:
        """
        Query artifacts with various filters and analytics
        
        Args:
            filters: Dictionary of filter criteria
            limit: Maximum number of results
            offset: Offset for pagination
            
        Returns:
            Dictionary with query results and analytics
        """
        try:
            # Get artifacts
            artifacts = self.artifacts_manager.query_artifacts(
                filters=filters,
                limit=limit,
                offset=offset
            )
            
            # Convert to dictionaries
            artifacts_data = []
            for artifact in artifacts:
                artifact_dict = asdict(artifact)
                # Convert datetime objects to strings
                artifact_dict['created_at'] = artifact.created_at.isoformat()
                artifact_dict['last_accessed'] = artifact.last_accessed.isoformat()
                artifacts_data.append(artifact_dict)
            
            # Calculate analytics
            analytics = self._calculate_query_analytics(artifacts)
            
            return {
                "success": True,
                "artifacts": artifacts_data,
                "total_count": len(artifacts_data),
                "analytics": analytics,
                "filters_applied": filters or {},
                "pagination": {
                    "limit": limit,
                    "offset": offset
                }
            }
            
        except Exception as e:
            logger.error(f"Failed to query artifacts: {e}")
            return {
                "success": False,
                "error": str(e),
                "timestamp": datetime.now(timezone.utc).isoformat()
            }
    
    def run_lifecycle_management(self, dry_run: bool = True) -> Dict[str, Any]:
        """
        Run automated lifecycle management
        
        Args:
            dry_run: If True, only simulate actions without executing
            
        Returns:
            Dictionary with lifecycle management results
        """
        try:
            logger.info(f"Running lifecycle management (dry_run={dry_run})")
            
            # Run lifecycle management
            results = self.lifecycle_manager.run_lifecycle_management(dry_run=dry_run)
            
            # Get cost analysis
            cost_analysis = self.lifecycle_manager.get_storage_cost_analysis()
            
            return {
                "success": True,
                "lifecycle_results": results,
                "cost_analysis": cost_analysis,
                "dry_run": dry_run,
                "timestamp": datetime.now(timezone.utc).isoformat()
            }
            
        except Exception as e:
            logger.error(f"Lifecycle management failed: {e}")
            return {
                "success": False,
                "error": str(e),
                "timestamp": datetime.now(timezone.utc).isoformat()
            }
    
    def get_storage_analytics(self) -> Dict[str, Any]:
        """
        Get comprehensive storage analytics
        
        Returns:
            Dictionary with storage analytics
        """
        try:
            # Get cost analysis
            cost_analysis = self.lifecycle_manager.get_storage_cost_analysis()
            
            # Get storage distribution
            storage_distribution = self._get_storage_distribution()
            
            # Get access patterns
            access_patterns = self._get_access_patterns()
            
            # Get compression statistics
            compression_stats = self._get_compression_statistics()
            
            return {
                "success": True,
                "cost_analysis": cost_analysis,
                "storage_distribution": storage_distribution,
                "access_patterns": access_patterns,
                "compression_statistics": compression_stats,
                "timestamp": datetime.now(timezone.utc).isoformat()
            }
            
        except Exception as e:
            logger.error(f"Failed to get storage analytics: {e}")
            return {
                "success": False,
                "error": str(e),
                "timestamp": datetime.now(timezone.utc).isoformat()
            }
    
    def move_old_artifacts_to_archive(self, max_age_days: int = 30,
                                     dry_run: bool = True) -> Dict[str, Any]:
        """
        Move old artifacts to archive tier instead of deleting them
        
        Args:
            max_age_days: Maximum age in days before moving to archive
            dry_run: If True, only simulate the move
            
        Returns:
            Dictionary with move results
        """
        try:
            logger.info(f"Moving artifacts older than {max_age_days} days to archive (dry_run={dry_run})")
            
            # Clean up cache only (not the actual artifacts)
            self.artifacts_manager.cleanup_cache(max_age_days=max_age_days)
            
            # Get old artifacts that are not already in archive
            cutoff_date = datetime.now(timezone.utc) - timedelta(days=max_age_days)
            old_artifacts = self.artifacts_manager.query_artifacts({
                "created_after": cutoff_date.isoformat()
            })
            
            # Filter out artifacts already in archive or deep_archive
            artifacts_to_move = [
                a for a in old_artifacts 
                if a.storage_tier.value not in ['archive', 'deep_archive']
            ]
            
            move_results = {
                "artifacts_processed": len(artifacts_to_move),
                "artifacts_moved_to_archive": 0,
                "space_optimized_gb": 0
            }
            
            if not dry_run:
                # Move old artifacts to archive tier
                for artifact in artifacts_to_move:
                    try:
                        # Transition to archive tier
                        from .massive_artifacts_manager import StorageTier
                        success = self.artifacts_manager._transition_artifact_to_tier(
                            artifact.artifact_id, 
                            StorageTier.ARCHIVE
                        )
                        
                        if success:
                            move_results["artifacts_moved_to_archive"] += 1
                            move_results["space_optimized_gb"] += artifact.original_size / (1024**3)
                        
                    except Exception as e:
                        logger.error(f"Failed to move artifact {artifact.artifact_id} to archive: {e}")
            
            return {
                "success": True,
                "move_results": move_results,
                "dry_run": dry_run,
                "note": "Files are moved to archive tier, not deleted",
                "timestamp": datetime.now(timezone.utc).isoformat()
            }
            
        except Exception as e:
            logger.error(f"Move to archive failed: {e}")
            return {
                "success": False,
                "error": str(e),
                "timestamp": datetime.now(timezone.utc).isoformat()
            }
    
    def _calculate_query_analytics(self, artifacts: List[ArtifactMetadata]) -> Dict[str, Any]:
        """Calculate analytics for query results"""
        if not artifacts:
            return {}
        
        total_size = sum(a.original_size for a in artifacts)
        total_compressed_size = sum(a.compressed_size for a in artifacts)
        total_access_count = sum(a.access_count for a in artifacts)
        
        # Group by storage tier
        tier_distribution = {}
        for artifact in artifacts:
            tier = artifact.storage_tier.value
            if tier not in tier_distribution:
                tier_distribution[tier] = {"count": 0, "size_gb": 0}
            tier_distribution[tier]["count"] += 1
            tier_distribution[tier]["size_gb"] += artifact.original_size / (1024**3)
        
        return {
            "total_artifacts": len(artifacts),
            "total_size_gb": total_size / (1024**3),
            "total_compressed_size_gb": total_compressed_size / (1024**3),
            "average_compression_ratio": sum(a.compression_ratio for a in artifacts) / len(artifacts),
            "total_access_count": total_access_count,
            "tier_distribution": tier_distribution
        }
    
    def _get_storage_distribution(self) -> Dict[str, Any]:
        """Get storage distribution across tiers"""
        # This would query the database for storage distribution
        return {"hot": 0, "warm": 0, "cold": 0, "archive": 0}
    
    def _get_access_patterns(self) -> Dict[str, Any]:
        """Get access patterns and trends"""
        # This would analyze access logs for patterns
        return {"most_accessed": [], "access_trends": {}}
    
    def _get_compression_statistics(self) -> Dict[str, Any]:
        """Get compression statistics"""
        # This would calculate compression statistics
        return {"average_ratio": 0.0, "space_saved_gb": 0.0}
    
    def _delete_artifact_metadata(self, artifact_id: str):
        """Delete artifact metadata from database"""
        # This would delete from the metadata database
        pass
