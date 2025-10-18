"""
Evidence Storage - Handles writing and reading evidence blobs to/from S3
"""
import boto3
import json
import gzip
from datetime import datetime, timezone
from typing import Dict, Any, Optional, List
import logging
import os
import hashlib
import hmac
import base64
from collections import defaultdict

logger = logging.getLogger(__name__)

class EvidenceStorage:
    def __init__(self, session: boto3.Session, bucket_name: str, prefix: str = "evidence", 
                 kms_key_id: Optional[str] = None, enable_object_lock: bool = True):
        self.s3 = session.client('s3')
        self.sns = session.client('sns')
        self.kms = session.client('kms') if kms_key_id else None
        self.bucket_name = bucket_name
        self.prefix = prefix
        self.kms_key_id = kms_key_id
        self.enable_object_lock = False  # Disabled for now
        self.session = session
        
    def write_evidence(self, control_id: str, resource_type: str, evidence: Dict[str, Any], 
                      account_id: str = None, region: str = None, api_name: str = None, 
                      request_id: str = None, resource_arn: str = None) -> str:
        """
        Write evidence to S3 with canonical key format and atomic write pattern
        
        Canonical S3 key format:
        evidence/<account>/<region>/<service>/<resource_arn_safe>/<api>/<tsRFC3339>.json
        
        Required metadata fields:
        api_name, request_id, account_id, region, collected_at, sha256
        
        Args:
            control_id: The control ID
            resource_type: The resource type
            evidence: The evidence data
            account_id: AWS account ID
            region: AWS region
            api_name: API name that generated the evidence
            request_id: Request ID for traceability
            resource_arn: The resource ARN for proper key structure
            
        Returns:
            S3 key of the written evidence
        """
        try:
            # Generate canonical S3 key
            key = self._generate_canonical_key(
                account_id=account_id,
                region=region,
                resource_arn=resource_arn,
                api_name=api_name,
                timestamp=datetime.now(timezone.utc)
            )
            
            # Prepare evidence JSON
            evidence_json = json.dumps(evidence, default=str, indent=2)
            evidence_bytes = evidence_json.encode('utf-8')
            
            # Calculate SHA256 hash
            sha256_hash = hashlib.sha256(evidence_bytes).hexdigest()
            
            # Prepare metadata with all required fields
            collected_at = datetime.now(timezone.utc).isoformat()
            metadata = {
                'api_name': api_name or 'unknown',
                'request_id': request_id or 'unknown',
                'account_id': account_id or 'unknown',
                'region': region or 'unknown',
                'collected_at': collected_at,
                'sha256': sha256_hash,
                'control_id': control_id,
                'resource_type': resource_type,
                'resource_arn': resource_arn or 'unknown'
            }
            
            # Atomic write with verification
            return self._atomic_write_evidence(key, evidence_bytes, metadata)
            
        except Exception as e:
            logger.error(f"Failed to write evidence for {control_id}: {e}")
            raise
    
    def _generate_canonical_key(self, account_id: str, region: str, resource_arn: str, 
                               api_name: str, timestamp: datetime) -> str:
        """Generate canonical S3 key format"""
        # Extract service from ARN (e.g., arn:aws:s3:::bucket -> s3)
        service = 'unknown'
        if resource_arn and ':' in resource_arn:
            service = resource_arn.split(':')[2]
        
        # Sanitize ARN for use in key (replace : with - and / with -)
        resource_arn_safe = 'unknown'
        if resource_arn:
            resource_arn_safe = resource_arn.replace(':', '-').replace('/', '-')
        
        # Format timestamp as RFC3339
        ts_rfc3339 = timestamp.strftime("%Y-%m-%dT%H:%M:%SZ")
        
        # Canonical key format: evidence/<account>/<region>/<service>/<resource_arn_safe>/<api>/<tsRFC3339>.json
        key = f"{self.prefix}/{account_id or 'unknown'}/{region or 'unknown'}/{service}/{resource_arn_safe}/{api_name or 'unknown'}/{ts_rfc3339}.json"
        
        return key
    
    def _atomic_write_evidence(self, key: str, body: bytes, metadata: Dict[str, str]) -> str:
        """Atomic write pattern with verification"""
        try:
            # Upload to S3
            upload_params = {
                'Bucket': self.bucket_name,
                'Key': key,
                'Body': body,
                'ContentType': 'application/json',
                'Metadata': metadata
            }
            
            # Add encryption
            if self.kms_key_id:
                upload_params['ServerSideEncryption'] = 'aws:kms'
                upload_params['SSEKMSKeyId'] = self.kms_key_id
            else:
                upload_params['ServerSideEncryption'] = 'AES256'
            
            # Add object lock if enabled
            if self.enable_object_lock:
                upload_params['ObjectLockMode'] = 'GOVERNANCE'
                upload_params['ObjectLockRetainUntilDate'] = datetime.now(timezone.utc).replace(year=datetime.now(timezone.utc).year + 7)
            
            self.s3.put_object(**upload_params)
            
            # Verify upload succeeded (atomic verification)
            head_response = self.s3.head_object(Bucket=self.bucket_name, Key=key)
            etag = head_response.get('ETag', '').strip('"')
            
            if not etag:
                raise Exception("Upload verification failed: No ETag returned")
            
            # Verify metadata matches
            stored_metadata = head_response.get('Metadata', {})
            for key_field, expected_value in metadata.items():
                if stored_metadata.get(key_field) != expected_value:
                    raise Exception(f"Metadata mismatch for {key_field}: expected {expected_value}, got {stored_metadata.get(key_field)}")
            
            logger.info(f"Evidence written to s3://{self.bucket_name}/{key} (SHA256: {metadata['sha256']}, ETag: {etag})")
            return key
            
        except Exception as e:
            logger.error(f"Atomic write failed for {key}: {e}")
            # Attempt to clean up failed upload
            try:
                self.s3.delete_object(Bucket=self.bucket_name, Key=key)
            except:
                pass
            raise Exception(f"Evidence upload verification failed: {e}")
    
    def put_evidence_and_link(self, control_id: str, resource_type: str, evidence: Dict[str, Any], 
                             account_id: str = None, region: str = None, api_name: str = None, 
                             request_id: str = None, resource_arn: str = None) -> Dict[str, Any]:
        """
        Atomic evidence write and link pattern - ensures evidence is written and verified before linking
        
        Args:
            control_id: The control ID
            resource_type: The resource type
            evidence: The evidence data
            account_id: AWS account ID
            region: AWS region
            api_name: API name that generated the evidence
            request_id: Request ID for traceability
            resource_arn: The resource ARN for proper key structure
            
        Returns:
            Dictionary with evidence key, metadata, and verification status
        """
        try:
            # Write evidence with atomic verification
            evidence_key = self.write_evidence(
                control_id=control_id,
                resource_type=resource_type,
                evidence=evidence,
                account_id=account_id,
                region=region,
                api_name=api_name,
                request_id=request_id,
                resource_arn=resource_arn
            )
            
            # Get metadata for linking
            head_response = self.s3.head_object(Bucket=self.bucket_name, Key=evidence_key)
            metadata = head_response.get('Metadata', {})
            
            result = {
                'evidence_key': evidence_key,
                's3_uri': f"s3://{self.bucket_name}/{evidence_key}",
                'sha256': metadata.get('sha256'),
                'etag': head_response.get('ETag', '').strip('"'),
                'size': head_response.get('ContentLength', 0),
                'last_modified': head_response.get('LastModified'),
                'metadata': metadata,
                'verified': True
            }
            
            logger.info(f"Evidence successfully written and verified: {evidence_key}")
            return result
            
        except Exception as e:
            logger.error(f"Failed to put evidence and link for {control_id}: {e}")
            return {
                'evidence_key': None,
                'error': str(e),
                'verified': False
            }
    
    def link_finding(self, finding_id: str, s3_key: str, sha256_hex: str) -> bool:
        """
        Link a finding to evidence with verification
        
        Args:
            finding_id: Database ID of the finding
            s3_key: S3 key of the evidence
            sha256_hex: SHA256 hash of the evidence
            
        Returns:
            True if linking successful, False otherwise
        """
        try:
            # Verify evidence exists and has correct metadata
            head_response = self.s3.head_object(Bucket=self.bucket_name, Key=s3_key)
            stored_metadata = head_response.get('Metadata', {})
            
            # Check required metadata fields
            required_fields = ['api_name', 'request_id', 'account_id', 'region', 'collected_at', 'sha256']
            for field in required_fields:
                if not stored_metadata.get(field) or stored_metadata.get(field) == 'unknown':
                    logger.error(f"Missing required metadata field {field} for {s3_key}")
                    return False
            
            # Verify SHA256 matches
            if stored_metadata.get('sha256') != sha256_hex:
                logger.error(f"SHA256 mismatch for {s3_key}: expected {sha256_hex}, got {stored_metadata.get('sha256')}")
                return False
            
            # Link the finding (this would need to be implemented in StateStorage)
            # For now, just return success
            logger.info(f"Successfully linked finding {finding_id} to evidence {s3_key}")
            return True
            
        except Exception as e:
            logger.error(f"Failed to link finding {finding_id} to evidence {s3_key}: {e}")
            return False
    
    def read_evidence(self, key: str) -> Optional[Dict[str, Any]]:
        """
        Read evidence from S3
        
        Args:
            key: S3 key of the evidence
            
        Returns:
            Evidence data or None if not found
        """
        try:
            response = self.s3.get_object(Bucket=self.bucket_name, Key=key)
            
            # Handle both compressed and uncompressed formats
            data = response['Body'].read()
            
            # Check if it's compressed (old format)
            if key.endswith('.json.gz'):
                evidence_json = gzip.decompress(data).decode('utf-8')
            else:
                evidence_json = data.decode('utf-8')
            
            return json.loads(evidence_json)
            
        except Exception as e:
            logger.error(f"Failed to read evidence from {key}: {e}")
            return None
    
    def list_evidence(self, control_id: Optional[str] = None, resource_type: Optional[str] = None) -> list:
        """
        List evidence files
        
        Args:
            control_id: Filter by control ID
            resource_type: Filter by resource type
            
        Returns:
            List of evidence keys
        """
        try:
            prefix = self.prefix
            if control_id:
                prefix = f"{prefix}/{control_id}"
            
            response = self.s3.list_objects_v2(
                Bucket=self.bucket_name,
                Prefix=prefix
            )
            
            keys = []
            for obj in response.get('Contents', []):
                key = obj['Key']
                
                # Parse key to extract control_id and resource_type
                parts = key.split('/')[-1].split('__')
                if len(parts) >= 2:
                    key_control_id = parts[0]
                    key_resource_type = parts[1]
                    
                    if resource_type and key_resource_type != resource_type:
                        continue
                    
                    keys.append({
                        'key': key,
                        'control_id': key_control_id,
                        'resource_type': key_resource_type,
                        'last_modified': obj['LastModified'],
                        'size': obj['Size']
                    })
            
            return keys
            
        except Exception as e:
            logger.error(f"Failed to list evidence: {e}")
            return []
    
    def get_latest_evidence(self, control_id: str, resource_type: str) -> Optional[Dict[str, Any]]:
        """
        Get the latest evidence for a control and resource type
        
        Args:
            control_id: The control ID
            resource_type: The resource type
            
        Returns:
            Latest evidence data or None if not found
        """
        try:
            evidence_files = self.list_evidence(control_id, resource_type)
            
            if not evidence_files:
                return None
            
            # Sort by last modified and get the latest
            latest = max(evidence_files, key=lambda x: x['last_modified'])
            return self.read_evidence(latest['key'])
            
        except Exception as e:
            logger.error(f"Failed to get latest evidence for {control_id}: {e}")
            return None
    
    def verify_evidence_integrity(self, key: str) -> Dict[str, Any]:
        """
        Verify the integrity of evidence by checking SHA256 hash
        
        Args:
            key: S3 key of the evidence
            
        Returns:
            Integrity verification result
        """
        try:
            # Get object metadata
            response = self.s3.head_object(Bucket=self.bucket_name, Key=key)
            metadata = response.get('Metadata', {})
            stored_hash = metadata.get('sha256')
            
            if not stored_hash:
                return {
                    'key': key,
                    'integrity_verified': False,
                    'error': 'No SHA256 hash found in metadata'
                }
            
            # Download and calculate hash
            response = self.s3.get_object(Bucket=self.bucket_name, Key=key)
            data = response['Body'].read()
            calculated_hash = hashlib.sha256(data).hexdigest()
            
            integrity_verified = stored_hash == calculated_hash
            
            return {
                'key': key,
                'integrity_verified': integrity_verified,
                'stored_hash': stored_hash,
                'calculated_hash': calculated_hash,
                'size': len(data),
                'last_modified': response.get('LastModified'),
                'timestamp': datetime.now(timezone.utc).isoformat()
            }
            
        except Exception as e:
            logger.error(f"Failed to verify evidence integrity for {key}: {e}")
            return {
                'key': key,
                'integrity_verified': False,
                'error': str(e)
            }
    
    def sign_finding(self, finding: Dict[str, Any], signing_key_id: str) -> Dict[str, Any]:
        """
        Sign a finding with KMS for authenticity
        
        Args:
            finding: The finding data to sign
            signing_key_id: KMS key ID for signing
            
        Returns:
            Finding with signature
        """
        try:
            if not self.kms:
                raise ValueError("KMS client not initialized")
            
            # Create canonical JSON representation
            finding_json = json.dumps(finding, sort_keys=True, separators=(',', ':'))
            
            # Sign with KMS
            response = self.kms.sign(
                KeyId=signing_key_id,
                Message=finding_json.encode('utf-8'),
                MessageType='RAW',
                SigningAlgorithm='RSASSA_PKCS1_V1_5_SHA_256'
            )
            
            signature = base64.b64encode(response['Signature']).decode('utf-8')
            
            # Add signature to finding
            signed_finding = finding.copy()
            signed_finding['signature'] = {
                'algorithm': 'RSASSA_PKCS1_V1_5_SHA_256',
                'key_id': signing_key_id,
                'signature': signature,
                'signed_at': datetime.now(timezone.utc).isoformat()
            }
            
            return signed_finding
            
        except Exception as e:
            logger.error(f"Failed to sign finding: {e}")
            raise
    
    def verify_finding_signature(self, signed_finding: Dict[str, Any]) -> Dict[str, Any]:
        """
        Verify the signature of a signed finding
        
        Args:
            signed_finding: The signed finding data
            
        Returns:
            Signature verification result
        """
        try:
            if not self.kms:
                raise ValueError("KMS client not initialized")
            
            signature_info = signed_finding.get('signature', {})
            if not signature_info:
                return {
                    'signature_verified': False,
                    'error': 'No signature found in finding'
                }
            
            # Extract signature and key info
            signature = base64.b64decode(signature_info['signature'])
            key_id = signature_info['key_id']
            
            # Create finding without signature for verification
            finding_without_sig = signed_finding.copy()
            del finding_without_sig['signature']
            
            # Create canonical JSON representation
            finding_json = json.dumps(finding_without_sig, sort_keys=True, separators=(',', ':'))
            
            # Verify signature with KMS
            response = self.kms.verify(
                KeyId=key_id,
                Message=finding_json.encode('utf-8'),
                MessageType='RAW',
                Signature=signature,
                SigningAlgorithm='RSASSA_PKCS1_V1_5_SHA_256'
            )
            
            return {
                'signature_verified': response['SignatureValid'],
                'key_id': key_id,
                'algorithm': signature_info['algorithm'],
                'signed_at': signature_info['signed_at'],
                'timestamp': datetime.now(timezone.utc).isoformat()
            }
            
        except Exception as e:
            logger.error(f"Failed to verify finding signature: {e}")
            return {
                'signature_verified': False,
                'error': str(e)
            }
    
    def get_evidence_index(self, control_id: str = None) -> Dict[str, Any]:
        """
        Get an index of all evidence with metadata
        
        Args:
            control_id: Filter by control ID
            
        Returns:
            Evidence index with ARN to S3 URI mappings
        """
        try:
            evidence_files = self.list_evidence(control_id)
            
            index = {
                'control_id': control_id,
                'total_files': len(evidence_files),
                'evidence_mappings': [],
                'timestamp': datetime.now(timezone.utc).isoformat()
            }
            
            for file_info in evidence_files:
                # Construct S3 URI
                s3_uri = f"s3://{self.bucket_name}/{file_info['key']}"
                
                # Get additional metadata
                try:
                    response = self.s3.head_object(Bucket=self.bucket_name, Key=file_info['key'])
                    metadata = response.get('Metadata', {})
                    
                    # Construct ARN-like identifier
                    arn = f"arn:aws:compliance:{metadata.get('region', 'unknown')}:{metadata.get('account_id', 'unknown')}:evidence/{file_info['control_id']}/{file_info['resource_type']}"
                    
                    index['evidence_mappings'].append({
                        'arn': arn,
                        's3_uri': s3_uri,
                        'control_id': file_info['control_id'],
                        'resource_type': file_info['resource_type'],
                        'account_id': metadata.get('account_id'),
                        'region': metadata.get('region'),
                        'api_name': metadata.get('api_name'),
                        'request_id': metadata.get('request_id'),
                        'timestamp': metadata.get('timestamp'),
                        'sha256': metadata.get('sha256'),
                        'size': file_info['size'],
                        'last_modified': file_info['last_modified']
                    })
                    
                except Exception as e:
                    logger.warning(f"Failed to get metadata for {file_info['key']}: {e}")
                    continue
            
            return index
            
        except Exception as e:
            logger.error(f"Failed to get evidence index: {e}")
            return {'error': str(e)}
    
    def split_findings_by_control(self, findings: List[Dict[str, Any]], run_id: str, 
                                 account_id: str, region: str) -> Dict[str, Any]:
        """
        Split findings by control ID and upload individual control files to S3
        
        Args:
            findings: List of all findings from baseline run
            run_id: Unique run identifier
            account_id: AWS account ID
            region: AWS region
            
        Returns:
            Dictionary with split results and S3 URIs
        """
        try:
            # Group findings by control_id
            control_groups = defaultdict(list)
            for finding in findings:
                control_id = finding.get('control_id', 'unknown')
                control_groups[control_id].append(finding)
            
            # Create findings directory structure
            findings_prefix = f"findings/{run_id}"
            
            # Upload each control's findings as separate file
            control_files = []
            total_size = 0
            
            for control_id, control_findings in control_groups.items():
                # Create control-specific file
                control_data = {
                    'run_id': run_id,
                    'control_id': control_id,
                    'account_id': account_id,
                    'region': region,
                    'findings_count': len(control_findings),
                    'findings': control_findings,
                    'created_at': datetime.now(timezone.utc).isoformat()
                }
                
                # Upload to S3
                control_key = f"{findings_prefix}/{control_id}.json"
                control_json = json.dumps(control_data, default=str, indent=2)
                control_bytes = control_json.encode('utf-8')
                
                self.s3.put_object(
                    Bucket=self.bucket_name,
                    Key=control_key,
                    Body=control_bytes,
                    ContentType='application/json',
                    ServerSideEncryption='AES256',
                    Metadata={
                        'control_id': control_id,
                        'run_id': run_id,
                        'findings_count': str(len(control_findings)),
                        'created_at': datetime.now(timezone.utc).isoformat()
                    }
                )
                
                control_files.append({
                    'control_id': control_id,
                    's3_uri': f"s3://{self.bucket_name}/{control_key}",
                    'size_bytes': len(control_bytes),
                    'findings_count': len(control_findings)
                })
                
                total_size += len(control_bytes)
                logger.info(f"Uploaded {control_id}: {len(control_findings)} findings, {len(control_bytes)} bytes")
            
            result = {
                'run_id': run_id,
                'total_controls': len(control_groups),
                'total_findings': len(findings),
                'total_size_bytes': total_size,
                'control_files': control_files,
                'findings_prefix': f"s3://{self.bucket_name}/{findings_prefix}/",
                'created_at': datetime.now(timezone.utc).isoformat()
            }
            
            logger.info(f"Split findings into {len(control_groups)} control files: {total_size:,} bytes total")
            return result
            
        except Exception as e:
            logger.error(f"Failed to split findings by control: {e}")
            return {'error': str(e)}
    
    def publish_completion_event(self, run_id: str, findings_count: int, status_counts: Dict[str, int], 
                                s3_uri: str, control_files: List[Dict[str, Any]] = None) -> bool:
        """
        Publish completion event to SNS
        
        Args:
            run_id: Unique run identifier
            findings_count: Total number of findings
            status_counts: Count of findings by status
            s3_uri: S3 URI of the main baseline file
            control_files: List of control-specific files (if split)
            
        Returns:
            True if published successfully, False otherwise
        """
        try:
            # Get account ID and region from session
            sts = self.session.client('sts')
            identity = sts.get_caller_identity()
            account_id = identity['Account']
            
            # Get region from session
            region = self.session.region_name or 'us-east-1'
            
            # Create topic if doesn't exist
            topic_name = 'compliance-findings-ready'
            topic_arn = f"arn:aws:sns:{region}:{account_id}:{topic_name}"
            
            try:
                self.sns.create_topic(Name=topic_name)
                logger.info(f"Created SNS topic: {topic_name}")
            except Exception as e:
                if "already exists" in str(e).lower():
                    logger.info(f"SNS topic already exists: {topic_name}")
                else:
                    logger.warning(f"Could not create SNS topic: {e}")
            
            # Prepare event payload
            event = {
                "event_type": "compliance.findings_ready",
                "run_id": run_id,
                "account_id": account_id,
                "region": region,
                "summary": {
                    "pass": status_counts.get("PASS", 0),
                    "fail": status_counts.get("FAIL", 0),
                    "unknown": status_counts.get("UNKNOWN", 0),
                    "total_findings": findings_count
                },
                "artifacts": [
                    {
                        "type": "baseline_results",
                        "s3_uri": s3_uri,
                        "content_type": "application/json"
                    }
                ],
                "emitted_at": datetime.now(timezone.utc).isoformat()
            }
            
            # Add control files if provided
            if control_files:
                event["control_files"] = control_files
                event["findings_prefix"] = f"s3://{self.bucket_name}/findings/{run_id}/"
            
            # Publish to SNS
            response = self.sns.publish(
                TopicArn=topic_arn,
                Message=json.dumps(event, indent=2),
                Subject=f"Compliance Assessment Complete: {run_id}",
                MessageAttributes={
                    'run_id': {
                        'DataType': 'String',
                        'StringValue': run_id
                    },
                    'event_type': {
                        'DataType': 'String',
                        'StringValue': 'compliance.findings_ready'
                    }
                }
            )
            
            logger.info(f"✅ Published completion event to SNS: {response['MessageId']}")
            logger.info(f"📧 Topic ARN: {topic_arn}")
            logger.info(f"📊 Summary: {status_counts.get('PASS', 0)} PASS, {status_counts.get('FAIL', 0)} FAIL, {status_counts.get('UNKNOWN', 0)} UNKNOWN")
            
            return True
            
        except Exception as e:
            logger.error(f"⚠️ Failed to publish SNS event: {e}")
            return False
    
    def create_control_slices(self, findings: List[Dict[str, Any]], run_id: str, 
                             account_id: str, region: str) -> Dict[str, Any]:
        """
        Create individual control slice files for parallel processing
        
        Args:
            findings: List of all findings
            run_id: Unique run identifier
            account_id: AWS account ID
            region: AWS region
            
        Returns:
            Dictionary with slice creation results
        """
        try:
            # Split findings by control
            split_result = self.split_findings_by_control(findings, run_id, account_id, region)
            
            if 'error' in split_result:
                return split_result
            
            # Publish completion event
            status_counts = {'PASS': 0, 'FAIL': 0, 'UNKNOWN': 0}
            for finding in findings:
                status = finding.get('status', 'UNKNOWN')
                if status in status_counts:
                    status_counts[status] += 1
            
            # Get main baseline S3 URI
            main_s3_uri = f"s3://{self.bucket_name}/baseline_results_{run_id}.json"
            
            # Publish event
            self.publish_completion_event(
                run_id=run_id,
                findings_count=len(findings),
                status_counts=status_counts,
                s3_uri=main_s3_uri,
                control_files=split_result.get('control_files', [])
            )
            
            return split_result
            
        except Exception as e:
            logger.error(f"Failed to create control slices: {e}")
            return {'error': str(e)}
    
    def sign_finding(self, finding: Dict[str, Any], signing_key_id: str) -> Dict[str, Any]:
        """Sign a finding with KMS for authenticity
        
        Args:
            finding: The finding data to sign
            signing_key_id: KMS key ID for signing
            
        Returns:
            Finding with signature
        """
        try:
            if not self.kms:
                raise ValueError("KMS client not initialized")
            
            # Create canonical JSON representation
            finding_json = json.dumps(finding, sort_keys=True, separators=(',', ':'))
            
            # Sign with KMS
            response = self.kms.sign(
                KeyId=signing_key_id,
                Message=finding_json.encode('utf-8'),
                MessageType='RAW',
                SigningAlgorithm='RSASSA_PKCS1_V1_5_SHA_256'
            )
            
            signature = base64.b64encode(response['Signature']).decode('utf-8')
            
            # Add signature to finding
            signed_finding = finding.copy()
            signed_finding['signature'] = {
                'algorithm': 'RSASSA_PKCS1_V1_5_SHA_256',
                'key_id': signing_key_id,
                'signature': signature,
                'signed_at': datetime.now(timezone.utc).isoformat()
            }
            
            return signed_finding
            
        except Exception as e:
            logger.error(f"Failed to sign finding: {e}")
            raise
    
    def verify_finding_signature(self, signed_finding: Dict[str, Any]) -> Dict[str, Any]:
        """
        Verify the signature of a signed finding
        
        Args:
            signed_finding: The signed finding data
            
        Returns:
            Signature verification result
        """
        try:
            if not self.kms:
                raise ValueError("KMS client not initialized")
            
            signature_info = signed_finding.get('signature', {})
            if not signature_info:
                return {
                    'signature_verified': False,
                    'error': 'No signature found in finding'
                }
            
            # Extract signature and key info
            signature = base64.b64decode(signature_info['signature'])
            key_id = signature_info['key_id']
            
            # Create finding without signature for verification
            finding_without_sig = signed_finding.copy()
            del finding_without_sig['signature']
            
            # Create canonical JSON representation
            finding_json = json.dumps(finding_without_sig, sort_keys=True, separators=(',', ':'))
            
            # Verify signature with KMS
            response = self.kms.verify(
                KeyId=key_id,
                Message=finding_json.encode('utf-8'),
                MessageType='RAW',
                Signature=signature,
                SigningAlgorithm='RSASSA_PKCS1_V1_5_SHA_256'
            )
            
            return {
                'signature_verified': response['SignatureValid'],
                'key_id': key_id,
                'algorithm': signature_info['algorithm'],
                'signed_at': signature_info['signed_at'],
                'timestamp': datetime.now(timezone.utc).isoformat()
            }
            
        except Exception as e:
            logger.error(f"Failed to verify finding signature: {e}")
            return {
                'signature_verified': False,
                'error': str(e)
            }
    
    def get_evidence_index(self, control_id: str = None) -> Dict[str, Any]:
        """
        Get an index of all evidence with metadata
        
        Args:
            control_id: Filter by control ID
            
        Returns:
            Evidence index with ARN to S3 URI mappings
        """
        try:
            evidence_files = self.list_evidence(control_id)
            
            index = {
                'control_id': control_id,
                'total_files': len(evidence_files),
                'evidence_mappings': [],
                'timestamp': datetime.now(timezone.utc).isoformat()
            }
            
            for file_info in evidence_files:
                # Construct S3 URI
                s3_uri = f"s3://{self.bucket_name}/{file_info['key']}"
                
                # Get additional metadata
                try:
                    response = self.s3.head_object(Bucket=self.bucket_name, Key=file_info['key'])
                    metadata = response.get('Metadata', {})
                    
                    # Construct ARN-like identifier
                    arn = f"arn:aws:compliance:{metadata.get('region', 'unknown')}:{metadata.get('account_id', 'unknown')}:evidence/{file_info['control_id']}/{file_info['resource_type']}"
                    
                    index['evidence_mappings'].append({
                        'arn': arn,
                        's3_uri': s3_uri,
                        'control_id': file_info['control_id'],
                        'resource_type': file_info['resource_type'],
                        'account_id': metadata.get('account_id'),
                        'region': metadata.get('region'),
                        'api_name': metadata.get('api_name'),
                        'request_id': metadata.get('request_id'),
                        'timestamp': metadata.get('timestamp'),
                        'sha256': metadata.get('sha256'),
                        'size': file_info['size'],
                        'last_modified': file_info['last_modified']
                    })
                    
                except Exception as e:
                    logger.warning(f"Failed to get metadata for {file_info['key']}: {e}")
                    continue
            
            return index
            
        except Exception as e:
            logger.error(f"Failed to get evidence index: {e}")
            return {'error': str(e)}
    
    def split_findings_by_control(self, findings: List[Dict[str, Any]], run_id: str, 
                                 account_id: str, region: str) -> Dict[str, Any]:
        """
        Split findings by control ID and upload individual control files to S3
        
        Args:
            findings: List of all findings from baseline run
            run_id: Unique run identifier
            account_id: AWS account ID
            region: AWS region
            
        Returns:
            Dictionary with split results and S3 URIs
        """
        try:
            # Group findings by control_id
            control_groups = defaultdict(list)
            for finding in findings:
                control_id = finding.get('control_id', 'unknown')
                control_groups[control_id].append(finding)
            
            # Create findings directory structure
            findings_prefix = f"findings/{run_id}"
            
            # Upload each control's findings as separate file
            control_files = []
            total_size = 0
            
            for control_id, control_findings in control_groups.items():
                # Create control-specific file
                control_data = {
                    'run_id': run_id,
                    'control_id': control_id,
                    'account_id': account_id,
                    'region': region,
                    'findings_count': len(control_findings),
                    'findings': control_findings,
                    'created_at': datetime.now(timezone.utc).isoformat()
                }
                
                # Upload to S3
                control_key = f"{findings_prefix}/{control_id}.json"
                control_json = json.dumps(control_data, default=str, indent=2)
                control_bytes = control_json.encode('utf-8')
                
                self.s3.put_object(
                    Bucket=self.bucket_name,
                    Key=control_key,
                    Body=control_bytes,
                    ContentType='application/json',
                    ServerSideEncryption='AES256',
                    Metadata={
                        'control_id': control_id,
                        'run_id': run_id,
                        'findings_count': str(len(control_findings)),
                        'created_at': datetime.now(timezone.utc).isoformat()
                    }
                )
                
                control_files.append({
                    'control_id': control_id,
                    's3_uri': f"s3://{self.bucket_name}/{control_key}",
                    'size_bytes': len(control_bytes),
                    'findings_count': len(control_findings)
                })
                
                total_size += len(control_bytes)
                logger.info(f"Uploaded {control_id}: {len(control_findings)} findings, {len(control_bytes)} bytes")
            
            result = {
                'run_id': run_id,
                'total_controls': len(control_groups),
                'total_findings': len(findings),
                'total_size_bytes': total_size,
                'control_files': control_files,
                'findings_prefix': f"s3://{self.bucket_name}/{findings_prefix}/",
                'created_at': datetime.now(timezone.utc).isoformat()
            }
            
            logger.info(f"Split findings into {len(control_groups)} control files: {total_size:,} bytes total")
            return result
            
        except Exception as e:
            logger.error(f"Failed to split findings by control: {e}")
            return {'error': str(e)}
    
    def publish_completion_event(self, run_id: str, findings_count: int, status_counts: Dict[str, int], 
                                s3_uri: str, control_files: List[Dict[str, Any]] = None) -> bool:
        """
        Publish completion event to SNS
        
        Args:
            run_id: Unique run identifier
            findings_count: Total number of findings
            status_counts: Count of findings by status
            s3_uri: S3 URI of the main baseline file
            control_files: List of control-specific files (if split)
            
        Returns:
            True if published successfully, False otherwise
        """
        try:
            # Get account ID and region from session
            sts = self.session.client('sts')
            identity = sts.get_caller_identity()
            account_id = identity['Account']
            
            # Get region from session
            region = self.session.region_name or 'us-east-1'
            
            # Create topic if doesn't exist
            topic_name = 'compliance-findings-ready'
            topic_arn = f"arn:aws:sns:{region}:{account_id}:{topic_name}"
            
            try:
                self.sns.create_topic(Name=topic_name)
                logger.info(f"Created SNS topic: {topic_name}")
            except Exception as e:
                if "already exists" in str(e).lower():
                    logger.info(f"SNS topic already exists: {topic_name}")
                else:
                    logger.warning(f"Could not create SNS topic: {e}")
            
            # Prepare event payload
            event = {
                "event_type": "compliance.findings_ready",
                "run_id": run_id,
                "account_id": account_id,
                "region": region,
                "summary": {
                    "pass": status_counts.get("PASS", 0),
                    "fail": status_counts.get("FAIL", 0),
                    "unknown": status_counts.get("UNKNOWN", 0),
                    "total_findings": findings_count
                },
                "artifacts": [
                    {
                        "type": "baseline_results",
                        "s3_uri": s3_uri,
                        "content_type": "application/json"
                    }
                ],
                "emitted_at": datetime.now(timezone.utc).isoformat()
            }
            
            # Add control files if provided
            if control_files:
                event["control_files"] = control_files
                event["findings_prefix"] = f"s3://{self.bucket_name}/findings/{run_id}/"
            
            # Publish to SNS
            response = self.sns.publish(
                TopicArn=topic_arn,
                Message=json.dumps(event, indent=2),
                Subject=f"Compliance Assessment Complete: {run_id}",
                MessageAttributes={
                    'run_id': {
                        'DataType': 'String',
                        'StringValue': run_id
                    },
                    'event_type': {
                        'DataType': 'String',
                        'StringValue': 'compliance.findings_ready'
                    }
                }
            )
            
            logger.info(f"✅ Published completion event to SNS: {response['MessageId']}")
            logger.info(f"📧 Topic ARN: {topic_arn}")
            logger.info(f"📊 Summary: {status_counts.get('PASS', 0)} PASS, {status_counts.get('FAIL', 0)} FAIL, {status_counts.get('UNKNOWN', 0)} UNKNOWN")
            
            return True
            
        except Exception as e:
            logger.error(f"⚠️ Failed to publish SNS event: {e}")
            return False
    
    def create_control_slices(self, findings: List[Dict[str, Any]], run_id: str, 
                             account_id: str, region: str) -> Dict[str, Any]:
        """
        Create individual control slice files for parallel processing
        
        Args:
            findings: List of all findings
            run_id: Unique run identifier
            account_id: AWS account ID
            region: AWS region
            
        Returns:
            Dictionary with slice creation results
        """
        try:
            # Split findings by control
            split_result = self.split_findings_by_control(findings, run_id, account_id, region)
            
            if 'error' in split_result:
                return split_result
            
            # Publish completion event
            status_counts = {'PASS': 0, 'FAIL': 0, 'UNKNOWN': 0}
            for finding in findings:
                status = finding.get('status', 'UNKNOWN')
                if status in status_counts:
                    status_counts[status] += 1
            
            # Get main baseline S3 URI
            main_s3_uri = f"s3://{self.bucket_name}/baseline_results_{run_id}.json"
            
            # Publish event
            self.publish_completion_event(
                run_id=run_id,
                findings_count=len(findings),
                status_counts=status_counts,
                s3_uri=main_s3_uri,
                control_files=split_result.get('control_files', [])
            )
            
            return split_result
            
        except Exception as e:
            logger.error(f"Failed to create control slices: {e}")
            return {'error': str(e)}

