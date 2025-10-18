"""
Massive Artifacts Manager - Handles storage and retrieval of very large artifact files
Supports tiered storage, compression, deduplication, and efficient querying
"""
import boto3
import os
import json
import gzip
import hashlib
import logging
from datetime import datetime, timezone, timedelta
from typing import Dict, Any, List, Optional, Tuple, Iterator
from dataclasses import dataclass
from enum import Enum
import sqlite3
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
import zstandard as zstd

logger = logging.getLogger(__name__)

class StorageTier(Enum):
    HOT = "hot"           # Frequently accessed, fast retrieval
    WARM = "warm"         # Occasionally accessed, moderate cost
    COLD = "cold"         # Rarely accessed, low cost
    ARCHIVE = "archive"   # Long-term storage, very low cost

@dataclass
class ArtifactMetadata:
    artifact_id: str
    original_size: int
    compressed_size: int
    storage_tier: StorageTier
    s3_key: str
    checksum: str
    created_at: datetime
    last_accessed: datetime
    access_count: int
    compression_ratio: float
    tags: Dict[str, str]

class MassiveArtifactsManager:
    def __init__(self, session: boto3.Session, bucket_name: str, 
                 local_cache_dir: str = "/tmp/artifacts_cache",
                 max_cache_size_gb: int = 10):
        self.session = session
        self.s3 = session.client('s3')
        self.glacier = session.client('glacier')
        self.bucket_name = bucket_name
        self.local_cache_dir = local_cache_dir
        self.max_cache_size_bytes = max_cache_size_gb * 1024 * 1024 * 1024
        
        # Storage tier configurations
        self.tier_configs = {
            StorageTier.HOT: {
                'storage_class': 'STANDARD',
                'retention_days': 30,
                'max_size_gb': 100
            },
            StorageTier.WARM: {
                'storage_class': 'STANDARD_IA',
                'retention_days': 90,
                'max_size_gb': 500
            },
            StorageTier.COLD: {
                'storage_class': 'GLACIER',
                'retention_days': 365,
                'max_size_gb': 1000
            },
            StorageTier.ARCHIVE: {
                'storage_class': 'DEEP_ARCHIVE',
                'retention_days': 2555,  # 7 years
                'max_size_gb': 10000
            }
        }
        
        # Initialize local database for metadata
        self._init_metadata_db()
        self._ensure_cache_dir()
        
        # Compression settings
        self.compression_level = 6  # Balance between speed and ratio
        self.deduplication_enabled = True
        
    def _init_metadata_db(self):
        """Initialize SQLite database for artifact metadata"""
        self.metadata_db_path = os.path.join(self.local_cache_dir, "artifacts_metadata.db")
        conn = sqlite3.connect(self.metadata_db_path)
        cursor = conn.cursor()
        
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS artifacts (
                artifact_id TEXT PRIMARY KEY,
                original_size INTEGER,
                compressed_size INTEGER,
                storage_tier TEXT,
                s3_key TEXT,
                checksum TEXT,
                created_at TIMESTAMP,
                last_accessed TIMESTAMP,
                access_count INTEGER DEFAULT 0,
                compression_ratio REAL,
                tags TEXT,
                is_compressed BOOLEAN DEFAULT 1,
                is_deduplicated BOOLEAN DEFAULT 0,
                deduplication_key TEXT
            )
        """)
        
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS access_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                artifact_id TEXT,
                access_type TEXT,
                access_time TIMESTAMP,
                duration_ms INTEGER,
                success BOOLEAN,
                FOREIGN KEY (artifact_id) REFERENCES artifacts (artifact_id)
            )
        """)
        
        conn.commit()
        conn.close()
    
    def _ensure_cache_dir(self):
        """Ensure cache directory exists"""
        os.makedirs(self.local_cache_dir, exist_ok=True)
    
    def store_artifact(self, file_path: str, artifact_id: str = None, 
                      tags: Dict[str, str] = None, 
                      force_tier: StorageTier = None) -> ArtifactMetadata:
        """
        Store a large artifact with intelligent tiering and compression
        
        Args:
            file_path: Path to the artifact file
            artifact_id: Unique identifier (auto-generated if not provided)
            tags: Metadata tags for the artifact
            force_tier: Force specific storage tier
            
        Returns:
            ArtifactMetadata object
        """
        try:
            if not artifact_id:
                artifact_id = self._generate_artifact_id(file_path)
            
            file_size = os.path.getsize(file_path)
            logger.info(f"Storing artifact {artifact_id} ({file_size:,} bytes)")
            
            # Determine storage tier
            if force_tier:
                storage_tier = force_tier
            else:
                storage_tier = self._determine_storage_tier(file_size)
            
            # Check for deduplication
            deduplication_key = None
            if self.deduplication_enabled:
                deduplication_key = self._calculate_deduplication_key(file_path)
                existing_artifact = self._find_duplicate_artifact(deduplication_key)
                if existing_artifact:
                    logger.info(f"Found duplicate artifact: {existing_artifact.artifact_id}")
                    return existing_artifact
            
            # Compress the file
            compressed_data, compression_ratio = self._compress_file(file_path)
            
            # Generate S3 key
            s3_key = self._generate_s3_key(artifact_id, storage_tier)
            
            # Upload to S3
            self._upload_to_s3(compressed_data, s3_key, storage_tier, artifact_id)
            
            # Calculate checksum
            checksum = hashlib.sha256(compressed_data).hexdigest()
            
            # Create metadata
            metadata = ArtifactMetadata(
                artifact_id=artifact_id,
                original_size=file_size,
                compressed_size=len(compressed_data),
                storage_tier=storage_tier,
                s3_key=s3_key,
                checksum=checksum,
                created_at=datetime.now(timezone.utc),
                last_accessed=datetime.now(timezone.utc),
                access_count=0,
                compression_ratio=compression_ratio,
                tags=tags or {}
            )
            
            # Store metadata
            self._store_metadata(metadata, deduplication_key)
            
            logger.info(f"Artifact stored successfully: {artifact_id}")
            return metadata
            
        except Exception as e:
            logger.error(f"Failed to store artifact {artifact_id}: {e}")
            raise
    
    def retrieve_artifact(self, artifact_id: str, 
                         local_path: str = None) -> str:
        """
        Retrieve an artifact with intelligent caching and tier management
        
        Args:
            artifact_id: Artifact identifier
            local_path: Local path to save the file (auto-generated if not provided)
            
        Returns:
            Path to the retrieved file
        """
        try:
            start_time = time.time()
            
            # Get metadata
            metadata = self._get_metadata(artifact_id)
            if not metadata:
                raise ValueError(f"Artifact {artifact_id} not found")
            
            # Check local cache first
            cached_path = self._get_cached_path(artifact_id)
            if cached_path and os.path.exists(cached_path):
                logger.info(f"Retrieved from cache: {artifact_id}")
                self._update_access_log(artifact_id, "cache_hit", time.time() - start_time, True)
                self._update_access_metadata(artifact_id)
                return cached_path
            
            # Determine local path
            if not local_path:
                local_path = os.path.join(self.local_cache_dir, f"{artifact_id}_retrieved")
            
            # Download from S3
            compressed_data = self._download_from_s3(metadata.s3_key, metadata.storage_tier)
            
            # Decompress
            decompressed_data = self._decompress_data(compressed_data, metadata.original_size)
            
            # Save to local path
            with open(local_path, 'wb') as f:
                f.write(decompressed_data)
            
            # Update cache
            self._update_cache(artifact_id, local_path)
            
            # Update access metadata
            self._update_access_metadata(artifact_id)
            self._update_access_log(artifact_id, "s3_download", time.time() - start_time, True)
            
            # Consider promoting to higher tier if frequently accessed
            self._consider_tier_promotion(metadata)
            
            logger.info(f"Artifact retrieved successfully: {artifact_id}")
            return local_path
            
        except Exception as e:
            logger.error(f"Failed to retrieve artifact {artifact_id}: {e}")
            self._update_access_log(artifact_id, "error", time.time() - start_time, False)
            raise
    
    def query_artifacts(self, filters: Dict[str, Any] = None, 
                       limit: int = 100, offset: int = 0) -> List[ArtifactMetadata]:
        """
        Query artifacts with various filters
        
        Args:
            filters: Dictionary of filter criteria
            limit: Maximum number of results
            offset: Offset for pagination
            
        Returns:
            List of ArtifactMetadata objects
        """
        try:
            conn = sqlite3.connect(self.metadata_db_path)
            cursor = conn.cursor()
            
            # Build query
            query = "SELECT * FROM artifacts WHERE 1=1"
            params = []
            
            if filters:
                if 'storage_tier' in filters:
                    query += " AND storage_tier = ?"
                    params.append(filters['storage_tier'])
                
                if 'min_size' in filters:
                    query += " AND original_size >= ?"
                    params.append(filters['min_size'])
                
                if 'max_size' in filters:
                    query += " AND original_size <= ?"
                    params.append(filters['max_size'])
                
                if 'created_after' in filters:
                    query += " AND created_at >= ?"
                    params.append(filters['created_after'])
                
                if 'tags' in filters:
                    for key, value in filters['tags'].items():
                        query += " AND tags LIKE ?"
                        params.append(f'%"{key}":"{value}"%')
            
            query += " ORDER BY last_accessed DESC LIMIT ? OFFSET ?"
            params.extend([limit, offset])
            
            cursor.execute(query, params)
            rows = cursor.fetchall()
            
            artifacts = []
            for row in rows:
                metadata = ArtifactMetadata(
                    artifact_id=row[0],
                    original_size=row[1],
                    compressed_size=row[2],
                    storage_tier=StorageTier(row[3]),
                    s3_key=row[4],
                    checksum=row[5],
                    created_at=datetime.fromisoformat(row[6]),
                    last_accessed=datetime.fromisoformat(row[7]),
                    access_count=row[8],
                    compression_ratio=row[9],
                    tags=json.loads(row[10]) if row[10] else {}
                )
                artifacts.append(metadata)
            
            conn.close()
            return artifacts
            
        except Exception as e:
            logger.error(f"Failed to query artifacts: {e}")
            return []
    
    def stream_artifact(self, artifact_id: str, chunk_size: int = 1024 * 1024) -> Iterator[bytes]:
        """
        Stream an artifact in chunks without loading it entirely into memory
        
        Args:
            artifact_id: Artifact identifier
            chunk_size: Size of each chunk in bytes
            
        Yields:
            Chunks of the artifact data
        """
        try:
            metadata = self._get_metadata(artifact_id)
            if not metadata:
                raise ValueError(f"Artifact {artifact_id} not found")
            
            # Download from S3 in chunks
            response = self.s3.get_object(
                Bucket=self.bucket_name,
                Key=metadata.s3_key
            )
            
            # Stream and decompress
            decompressor = zstd.ZstdDecompressor()
            stream = decompressor.stream_reader(response['Body'])
            
            while True:
                chunk = stream.read(chunk_size)
                if not chunk:
                    break
                yield chunk
                
        except Exception as e:
            logger.error(f"Failed to stream artifact {artifact_id}: {e}")
            raise
    
    def cleanup_cache(self, max_age_days: int = 7):
        """Clean up old cached files"""
        try:
            cutoff_time = datetime.now(timezone.utc) - timedelta(days=max_age_days)
            
            conn = sqlite3.connect(self.metadata_db_path)
            cursor = conn.cursor()
            
            # Find old cached files
            cursor.execute("""
                SELECT artifact_id FROM artifacts 
                WHERE last_accessed < ? AND access_count < 5
            """, (cutoff_time.isoformat(),))
            
            old_artifacts = cursor.fetchall()
            
            for (artifact_id,) in old_artifacts:
                cached_path = self._get_cached_path(artifact_id)
                if cached_path and os.path.exists(cached_path):
                    os.remove(cached_path)
                    logger.info(f"Cleaned up cached file: {artifact_id}")
            
            conn.close()
            
        except Exception as e:
            logger.error(f"Failed to cleanup cache: {e}")
    
    def _determine_storage_tier(self, file_size: int) -> StorageTier:
        """Determine appropriate storage tier based on file size and access patterns"""
        size_gb = file_size / (1024 * 1024 * 1024)
        
        if size_gb <= 1:
            return StorageTier.HOT
        elif size_gb <= 10:
            return StorageTier.WARM
        elif size_gb <= 100:
            return StorageTier.COLD
        else:
            return StorageTier.ARCHIVE
    
    def _compress_file(self, file_path: str) -> Tuple[bytes, float]:
        """Compress file using zstandard compression"""
        with open(file_path, 'rb') as f:
            data = f.read()
        
        compressor = zstd.ZstdCompressor(level=self.compression_level)
        compressed_data = compressor.compress(data)
        
        compression_ratio = len(compressed_data) / len(data)
        return compressed_data, compression_ratio
    
    def _decompress_data(self, compressed_data: bytes, original_size: int) -> bytes:
        """Decompress data using zstandard"""
        decompressor = zstd.ZstdDecompressor()
        return decompressor.decompress(compressed_data)
    
    def _generate_artifact_id(self, file_path: str) -> str:
        """Generate unique artifact ID"""
        timestamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        filename = os.path.basename(file_path)
        return f"{filename}_{timestamp}_{hashlib.md5(filename.encode()).hexdigest()[:8]}"
    
    def _generate_s3_key(self, artifact_id: str, storage_tier: StorageTier) -> str:
        """Generate S3 key for artifact"""
        return f"artifacts/{storage_tier.value}/{artifact_id}.zst"
    
    def _upload_to_s3(self, data: bytes, s3_key: str, storage_tier: StorageTier, artifact_id: str):
        """Upload data to S3 with appropriate storage class"""
        config = self.tier_configs[storage_tier]
        
        self.s3.put_object(
            Bucket=self.bucket_name,
            Key=s3_key,
            Body=data,
            StorageClass=config['storage_class'],
            ContentType='application/zstd',
            Metadata={
                'artifact_id': artifact_id,
                'storage_tier': storage_tier.value,
                'compression': 'zstd'
            }
        )
    
    def _download_from_s3(self, s3_key: str, storage_tier: StorageTier) -> bytes:
        """Download data from S3"""
        response = self.s3.get_object(Bucket=self.bucket_name, Key=s3_key)
        return response['Body'].read()
    
    def _calculate_deduplication_key(self, file_path: str) -> str:
        """Calculate deduplication key for file"""
        # Use first and last 1MB + file size for quick deduplication
        file_size = os.path.getsize(file_path)
        
        with open(file_path, 'rb') as f:
            # Read first 1MB
            first_chunk = f.read(1024 * 1024)
            
            # Read last 1MB
            f.seek(max(0, file_size - 1024 * 1024))
            last_chunk = f.read(1024 * 1024)
        
        # Combine for deduplication key
        combined = f"{file_size}:{first_chunk.hex()}:{last_chunk.hex()}"
        return hashlib.sha256(combined.encode()).hexdigest()
    
    def _find_duplicate_artifact(self, deduplication_key: str) -> Optional[ArtifactMetadata]:
        """Find existing artifact with same deduplication key"""
        conn = sqlite3.connect(self.metadata_db_path)
        cursor = conn.cursor()
        
        cursor.execute("""
            SELECT * FROM artifacts WHERE deduplication_key = ?
        """, (deduplication_key,))
        
        row = cursor.fetchone()
        conn.close()
        
        if row:
            return ArtifactMetadata(
                artifact_id=row[0],
                original_size=row[1],
                compressed_size=row[2],
                storage_tier=StorageTier(row[3]),
                s3_key=row[4],
                checksum=row[5],
                created_at=datetime.fromisoformat(row[6]),
                last_accessed=datetime.fromisoformat(row[7]),
                access_count=row[8],
                compression_ratio=row[9],
                tags=json.loads(row[10]) if row[10] else {}
            )
        
        return None
    
    def _store_metadata(self, metadata: ArtifactMetadata, deduplication_key: str = None):
        """Store artifact metadata in database"""
        conn = sqlite3.connect(self.metadata_db_path)
        cursor = conn.cursor()
        
        cursor.execute("""
            INSERT OR REPLACE INTO artifacts 
            (artifact_id, original_size, compressed_size, storage_tier, s3_key, 
             checksum, created_at, last_accessed, access_count, compression_ratio, 
             tags, is_compressed, is_deduplicated, deduplication_key)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            metadata.artifact_id,
            metadata.original_size,
            metadata.compressed_size,
            metadata.storage_tier.value,
            metadata.s3_key,
            metadata.checksum,
            metadata.created_at.isoformat(),
            metadata.last_accessed.isoformat(),
            metadata.access_count,
            metadata.compression_ratio,
            json.dumps(metadata.tags),
            True,
            deduplication_key is not None,
            deduplication_key
        ))
        
        conn.commit()
        conn.close()
    
    def _get_metadata(self, artifact_id: str) -> Optional[ArtifactMetadata]:
        """Get artifact metadata from database"""
        conn = sqlite3.connect(self.metadata_db_path)
        cursor = conn.cursor()
        
        cursor.execute("SELECT * FROM artifacts WHERE artifact_id = ?", (artifact_id,))
        row = cursor.fetchone()
        conn.close()
        
        if row:
            return ArtifactMetadata(
                artifact_id=row[0],
                original_size=row[1],
                compressed_size=row[2],
                storage_tier=StorageTier(row[3]),
                s3_key=row[4],
                checksum=row[5],
                created_at=datetime.fromisoformat(row[6]),
                last_accessed=datetime.fromisoformat(row[7]),
                access_count=row[8],
                compression_ratio=row[9],
                tags=json.loads(row[10]) if row[10] else {}
            )
        
        return None
    
    def _get_cached_path(self, artifact_id: str) -> Optional[str]:
        """Get cached file path if exists"""
        return os.path.join(self.local_cache_dir, f"{artifact_id}_cached")
    
    def _update_cache(self, artifact_id: str, file_path: str):
        """Update local cache"""
        cached_path = self._get_cached_path(artifact_id)
        if os.path.exists(cached_path):
            os.remove(cached_path)
        
        # Copy to cache
        import shutil
        shutil.copy2(file_path, cached_path)
    
    def _update_access_metadata(self, artifact_id: str):
        """Update access metadata"""
        conn = sqlite3.connect(self.metadata_db_path)
        cursor = conn.cursor()
        
        cursor.execute("""
            UPDATE artifacts 
            SET last_accessed = ?, access_count = access_count + 1
            WHERE artifact_id = ?
        """, (datetime.now(timezone.utc).isoformat(), artifact_id))
        
        conn.commit()
        conn.close()
    
    def _update_access_log(self, artifact_id: str, access_type: str, duration: float, success: bool):
        """Update access log"""
        conn = sqlite3.connect(self.metadata_db_path)
        cursor = conn.cursor()
        
        cursor.execute("""
            INSERT INTO access_logs (artifact_id, access_type, access_time, duration_ms, success)
            VALUES (?, ?, ?, ?, ?)
        """, (artifact_id, access_type, datetime.now(timezone.utc).isoformat(), 
              int(duration * 1000), success))
        
        conn.commit()
        conn.close()
    
    def _consider_tier_promotion(self, metadata: ArtifactMetadata):
        """Consider promoting artifact to higher tier if frequently accessed"""
        if metadata.access_count > 10 and metadata.storage_tier != StorageTier.HOT:
            logger.info(f"Considering tier promotion for {metadata.artifact_id}")
            # Implementation would move artifact to higher tier
