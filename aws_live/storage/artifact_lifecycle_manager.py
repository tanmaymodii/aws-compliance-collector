"""
Artifact Lifecycle Manager - Handles automated lifecycle management for massive artifacts
Includes archival, deletion, tier transitions, and cost optimization
"""
import boto3
import logging
from datetime import datetime, timezone, timedelta
from typing import Dict, Any, List, Optional
from dataclasses import dataclass
from enum import Enum
import json
import sqlite3
from concurrent.futures import ThreadPoolExecutor
import threading

logger = logging.getLogger(__name__)

class LifecycleAction(Enum):
    ARCHIVE = "archive"
    DELETE = "delete"
    TRANSITION = "transition"
    COMPRESS = "compress"
    DEDUPLICATE = "deduplicate"

@dataclass
class LifecycleRule:
    name: str
    conditions: Dict[str, Any]
    actions: List[LifecycleAction]
    priority: int
    enabled: bool = True

class ArtifactLifecycleManager:
    def __init__(self, session: boto3.Session, bucket_name: str, 
                 metadata_db_path: str):
        self.session = session
        self.s3 = session.client('s3')
        self.glacier = session.client('glacier')
        self.bucket_name = bucket_name
        self.metadata_db_path = metadata_db_path
        
        # Default lifecycle rules - NO DELETION, only tier transitions
        self.lifecycle_rules = [
            LifecycleRule(
                name="hot_to_warm",
                conditions={
                    "storage_tier": "hot",
                    "last_accessed_days": 30,
                    "access_count_max": 5
                },
                actions=[LifecycleAction.TRANSITION],
                priority=1
            ),
            LifecycleRule(
                name="warm_to_cold",
                conditions={
                    "storage_tier": "warm",
                    "last_accessed_days": 90,
                    "access_count_max": 2
                },
                actions=[LifecycleAction.TRANSITION],
                priority=2
            ),
            LifecycleRule(
                name="cold_to_archive",
                conditions={
                    "storage_tier": "cold",
                    "last_accessed_days": 365,
                    "access_count_max": 1
                },
                actions=[LifecycleAction.TRANSITION],
                priority=3
            ),
            # Additional rule to move very old archive files to deepest archive
            LifecycleRule(
                name="archive_to_deep_archive",
                conditions={
                    "storage_tier": "archive",
                    "last_accessed_days": 1095,  # 3 years in archive
                    "access_count_max": 0
                },
                actions=[LifecycleAction.TRANSITION],
                priority=4
            ),
            LifecycleRule(
                name="deduplication",
                conditions={
                    "duplicate_threshold": 0.95,  # 95% similarity
                    "size_min_gb": 1
                },
                actions=[LifecycleAction.DEDUPLICATE],
                priority=5
            )
        ]
    
    def run_lifecycle_management(self, dry_run: bool = True) -> Dict[str, Any]:
        """
        Run lifecycle management on all artifacts
        
        Args:
            dry_run: If True, only simulate actions without executing
            
        Returns:
            Summary of actions taken
        """
        try:
            logger.info(f"Starting lifecycle management (dry_run={dry_run})")
            
            # Get all artifacts
            artifacts = self._get_all_artifacts()
            logger.info(f"Processing {len(artifacts)} artifacts")
            
            actions_taken = {
                "archived": 0,
                "deleted": 0,
                "transitions": 0,
                "deduplicated": 0,
                "errors": 0
            }
            
            # Process artifacts in parallel
            with ThreadPoolExecutor(max_workers=10) as executor:
                futures = []
                
                for artifact in artifacts:
                    future = executor.submit(
                        self._process_artifact_lifecycle, 
                        artifact, dry_run
                    )
                    futures.append(future)
                
                # Collect results
                for future in futures:
                    try:
                        result = future.result()
                        for action, count in result.items():
                            actions_taken[action] += count
                    except Exception as e:
                        logger.error(f"Error processing artifact: {e}")
                        actions_taken["errors"] += 1
            
            logger.info(f"Lifecycle management completed: {actions_taken}")
            return actions_taken
            
        except Exception as e:
            logger.error(f"Lifecycle management failed: {e}")
            return {"error": str(e)}
    
    def _process_artifact_lifecycle(self, artifact: Dict[str, Any], 
                                   dry_run: bool) -> Dict[str, int]:
        """Process lifecycle for a single artifact"""
        actions_taken = {
            "archived": 0,
            "deleted": 0,
            "transitions": 0,
            "deduplicated": 0,
            "errors": 0
        }
        
        try:
            # Check each lifecycle rule
            for rule in self.lifecycle_rules:
                if not rule.enabled:
                    continue
                
                if self._evaluate_rule_conditions(rule, artifact):
                    logger.info(f"Rule '{rule.name}' matched for artifact {artifact['artifact_id']}")
                    
                    for action in rule.actions:
                        if action == LifecycleAction.TRANSITION:
                            if self._transition_artifact(artifact, rule, dry_run):
                                actions_taken["transitions"] += 1
                        
                        # REMOVED: DELETE action - files are never deleted automatically
                        # elif action == LifecycleAction.DELETE:
                        #     if self._delete_artifact(artifact, dry_run):
                        #         actions_taken["deleted"] += 1
                        
                        elif action == LifecycleAction.ARCHIVE:
                            if self._archive_artifact(artifact, dry_run):
                                actions_taken["archived"] += 1
                        
                        elif action == LifecycleAction.DEDUPLICATE:
                            if self._deduplicate_artifact(artifact, dry_run):
                                actions_taken["deduplicated"] += 1
                    
                    # Only apply first matching rule
                    break
        
        except Exception as e:
            logger.error(f"Error processing artifact {artifact['artifact_id']}: {e}")
            actions_taken["errors"] += 1
        
        return actions_taken
    
    def _evaluate_rule_conditions(self, rule: LifecycleRule, 
                                 artifact: Dict[str, Any]) -> bool:
        """Evaluate if artifact matches rule conditions"""
        conditions = rule.conditions
        
        # Check storage tier
        if "storage_tier" in conditions:
            if artifact.get("storage_tier") != conditions["storage_tier"]:
                return False
        
        # Check last accessed days
        if "last_accessed_days" in conditions:
            last_accessed = datetime.fromisoformat(artifact["last_accessed"])
            days_ago = (datetime.now(timezone.utc) - last_accessed).days
            if days_ago < conditions["last_accessed_days"]:
                return False
        
        # Check access count
        if "access_count_max" in conditions:
            if artifact.get("access_count", 0) > conditions["access_count_max"]:
                return False
        
        # Check created days
        if "created_days" in conditions:
            created_at = datetime.fromisoformat(artifact["created_at"])
            days_ago = (datetime.now(timezone.utc) - created_at).days
            if days_ago < conditions["created_days"]:
                return False
        
        # Check size minimum
        if "size_min_gb" in conditions:
            size_gb = artifact.get("original_size", 0) / (1024 * 1024 * 1024)
            if size_gb < conditions["size_min_gb"]:
                return False
        
        return True
    
    def _transition_artifact(self, artifact: Dict[str, Any], 
                           rule: LifecycleRule, dry_run: bool) -> bool:
        """Transition artifact to different storage tier - NO DELETION"""
        try:
            current_tier = artifact["storage_tier"]
            
            # Determine target tier based on rule
            if current_tier == "hot":
                target_tier = "warm"
            elif current_tier == "warm":
                target_tier = "cold"
            elif current_tier == "cold":
                target_tier = "archive"
            elif current_tier == "archive" and rule.name == "archive_to_deep_archive":
                target_tier = "deep_archive"
            else:
                return False
            
            if dry_run:
                logger.info(f"DRY RUN: Would transition {artifact['artifact_id']} from {current_tier} to {target_tier}")
                return True
            
            # Copy to new tier
            new_s3_key = f"artifacts/{target_tier}/{artifact['artifact_id']}.zst"
            
            # Copy object with new storage class
            storage_class = self._get_storage_class(target_tier)
            
            copy_source = {
                'Bucket': self.bucket_name,
                'Key': artifact['s3_key']
            }
            
            self.s3.copy_object(
                CopySource=copy_source,
                Bucket=self.bucket_name,
                Key=new_s3_key,
                StorageClass=storage_class
            )
            
            # Update metadata
            self._update_artifact_tier(artifact['artifact_id'], target_tier, new_s3_key)
            
            # Keep old object for redundancy - do NOT delete
            logger.info(f"Transitioned {artifact['artifact_id']} to {target_tier} (kept original in {current_tier})")
            return True
            
        except Exception as e:
            logger.error(f"Failed to transition artifact {artifact['artifact_id']}: {e}")
            return False
    
    def _delete_artifact(self, artifact: Dict[str, Any], dry_run: bool) -> bool:
        """Delete artifact permanently"""
        try:
            if dry_run:
                logger.info(f"DRY RUN: Would delete {artifact['artifact_id']}")
                return True
            
            # Delete from S3
            self.s3.delete_object(Bucket=self.bucket_name, Key=artifact['s3_key'])
            
            # Delete metadata
            self._delete_artifact_metadata(artifact['artifact_id'])
            
            logger.info(f"Deleted artifact {artifact['artifact_id']}")
            return True
            
        except Exception as e:
            logger.error(f"Failed to delete artifact {artifact['artifact_id']}: {e}")
            return False
    
    def _archive_artifact(self, artifact: Dict[str, Any], dry_run: bool) -> bool:
        """Archive artifact to Glacier"""
        try:
            if dry_run:
                logger.info(f"DRY RUN: Would archive {artifact['artifact_id']} to Glacier")
                return True
            
            # Create Glacier vault if not exists
            vault_name = f"artifacts-{self.bucket_name}"
            try:
                self.glacier.create_vault(vaultName=vault_name)
            except:
                pass  # Vault might already exist
            
            # Upload to Glacier
            with open(artifact['local_path'], 'rb') as f:
                archive_data = f.read()
            
            response = self.glacier.upload_archive(
                vaultName=vault_name,
                body=archive_data,
                archiveDescription=f"Artifact: {artifact['artifact_id']}"
            )
            
            # Update metadata with Glacier info
            self._update_artifact_glacier_info(
                artifact['artifact_id'], 
                vault_name, 
                response['archiveId']
            )
            
            logger.info(f"Archived {artifact['artifact_id']} to Glacier")
            return True
            
        except Exception as e:
            logger.error(f"Failed to archive artifact {artifact['artifact_id']}: {e}")
            return False
    
    def _deduplicate_artifact(self, artifact: Dict[str, Any], dry_run: bool) -> bool:
        """Find and deduplicate similar artifacts"""
        try:
            if dry_run:
                logger.info(f"DRY RUN: Would check for duplicates of {artifact['artifact_id']}")
                return True
            
            # Find similar artifacts
            similar_artifacts = self._find_similar_artifacts(artifact)
            
            if not similar_artifacts:
                return False
            
            # Keep the most recent one, delete others
            latest_artifact = max(similar_artifacts, 
                                key=lambda x: x['created_at'])
            
            for similar in similar_artifacts:
                if similar['artifact_id'] != latest_artifact['artifact_id']:
                    # Update references to point to latest
                    self._update_artifact_references(
                        similar['artifact_id'], 
                        latest_artifact['artifact_id']
                    )
                    
                    # Delete duplicate
                    self.s3.delete_object(
                        Bucket=self.bucket_name, 
                        Key=similar['s3_key']
                    )
                    
                    self._delete_artifact_metadata(similar['artifact_id'])
            
            logger.info(f"Deduplicated {len(similar_artifacts)} similar artifacts")
            return True
            
        except Exception as e:
            logger.error(f"Failed to deduplicate artifact {artifact['artifact_id']}: {e}")
            return False
    
    def _get_storage_class(self, tier: str) -> str:
        """Get S3 storage class for tier"""
        storage_classes = {
            "hot": "STANDARD",
            "warm": "STANDARD_IA", 
            "cold": "GLACIER",
            "archive": "DEEP_ARCHIVE",
            "deep_archive": "DEEP_ARCHIVE"  # Deepest tier for long-term retention
        }
        return storage_classes.get(tier, "STANDARD")
    
    def _get_all_artifacts(self) -> List[Dict[str, Any]]:
        """Get all artifacts from metadata database"""
        conn = sqlite3.connect(self.metadata_db_path)
        cursor = conn.cursor()
        
        cursor.execute("""
            SELECT artifact_id, original_size, compressed_size, storage_tier, 
                   s3_key, created_at, last_accessed, access_count, tags
            FROM artifacts
        """)
        
        artifacts = []
        for row in cursor.fetchall():
            artifacts.append({
                "artifact_id": row[0],
                "original_size": row[1],
                "compressed_size": row[2],
                "storage_tier": row[3],
                "s3_key": row[4],
                "created_at": row[5],
                "last_accessed": row[6],
                "access_count": row[7],
                "tags": json.loads(row[8]) if row[8] else {}
            })
        
        conn.close()
        return artifacts
    
    def _update_artifact_tier(self, artifact_id: str, new_tier: str, new_s3_key: str):
        """Update artifact tier in metadata"""
        conn = sqlite3.connect(self.metadata_db_path)
        cursor = conn.cursor()
        
        cursor.execute("""
            UPDATE artifacts 
            SET storage_tier = ?, s3_key = ?
            WHERE artifact_id = ?
        """, (new_tier, new_s3_key, artifact_id))
        
        conn.commit()
        conn.close()
    
    def _delete_artifact_metadata(self, artifact_id: str):
        """Delete artifact metadata"""
        conn = sqlite3.connect(self.metadata_db_path)
        cursor = conn.cursor()
        
        cursor.execute("DELETE FROM artifacts WHERE artifact_id = ?", (artifact_id,))
        cursor.execute("DELETE FROM access_logs WHERE artifact_id = ?", (artifact_id,))
        
        conn.commit()
        conn.close()
    
    def _find_similar_artifacts(self, artifact: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Find artifacts similar to the given one"""
        # This would implement similarity detection based on:
        # - File size similarity
        # - Content hash similarity
        # - Creation time proximity
        # - Tag similarity
        
        # For now, return empty list
        return []
    
    def _update_artifact_references(self, old_artifact_id: str, new_artifact_id: str):
        """Update references from old to new artifact"""
        # This would update any references in other systems
        pass
    
    def _update_artifact_glacier_info(self, artifact_id: str, vault_name: str, archive_id: str):
        """Update artifact with Glacier information"""
        conn = sqlite3.connect(self.metadata_db_path)
        cursor = conn.cursor()
        
        cursor.execute("""
            UPDATE artifacts 
            SET glacier_vault = ?, glacier_archive_id = ?
            WHERE artifact_id = ?
        """, (vault_name, archive_id, artifact_id))
        
        conn.commit()
        conn.close()
    
    def get_storage_cost_analysis(self) -> Dict[str, Any]:
        """Analyze storage costs across tiers"""
        try:
            conn = sqlite3.connect(self.metadata_db_path)
            cursor = conn.cursor()
            
            # Get cost analysis by tier
            cursor.execute("""
                SELECT storage_tier, 
                       COUNT(*) as count,
                       SUM(original_size) as total_size,
                       SUM(compressed_size) as compressed_size,
                       AVG(compression_ratio) as avg_compression
                FROM artifacts 
                GROUP BY storage_tier
            """)
            
            tier_analysis = {}
            for row in cursor.fetchall():
                tier_analysis[row[0]] = {
                    "count": row[1],
                    "total_size_gb": row[2] / (1024 * 1024 * 1024),
                    "compressed_size_gb": row[3] / (1024 * 1024 * 1024),
                    "avg_compression_ratio": row[4]
                }
            
            # Calculate estimated costs (simplified)
            cost_per_gb = {
                "hot": 0.023,      # S3 Standard
                "warm": 0.0125,    # S3 IA
                "cold": 0.004,     # Glacier
                "archive": 0.001   # Deep Archive
            }
            
            total_cost = 0
            for tier, data in tier_analysis.items():
                monthly_cost = data["compressed_size_gb"] * cost_per_gb.get(tier, 0.023)
                data["estimated_monthly_cost"] = monthly_cost
                total_cost += monthly_cost
            
            conn.close()
            
            return {
                "tier_analysis": tier_analysis,
                "total_estimated_monthly_cost": total_cost,
                "analysis_timestamp": datetime.now(timezone.utc).isoformat()
            }
            
        except Exception as e:
            logger.error(f"Failed to analyze storage costs: {e}")
            return {"error": str(e)}
