"""
Custom Evaluator - Evaluates controls using custom logic (boto3, CloudTrail Lake, etc.)
"""
import logging
from typing import Dict, Any, Optional
import boto3
from datetime import datetime, timedelta
import json

from .rules import RulesEngine

logger = logging.getLogger(__name__)

class CustomEvaluator:
    def __init__(self, session: boto3.Session):
        self.session = session
        self.rules_engine = RulesEngine()
        self.cloudtrail_lake = session.client('cloudtrail-lake')
        self.cloudtrail = session.client('cloudtrail')
        self.iam = session.client('iam')
        self.s3 = session.client('s3')
        self.ec2 = session.client('ec2')
        self.rds = session.client('rds')
        self.kms = session.client('kms')
    
    def evaluate(self, control: Dict[str, Any], resource_data: Dict[str, Any]) -> 'EvaluationResult':
        """
        Evaluate control using custom logic
        
        Args:
            control: Control definition
            resource_data: Resource data
            
        Returns:
            EvaluationResult
        """
        from .dispatcher import EvaluationResult
        
        try:
            control_id = control.get('id', 'unknown')
            live_sources = control.get('live_sources', [])
            pass_if = control.get('pass_if', 'true')
            
            # Collect evidence from live sources
            evidence = {}
            
            # CloudTrail Lake evidence
            if 'trail_lake' in live_sources:
                trail_lake_evidence = self._get_cloudtrail_lake_evidence(control, resource_data)
                evidence.update(trail_lake_evidence)
            
            # CloudTrail evidence
            if 'cloudtrail' in live_sources:
                cloudtrail_evidence = self._get_cloudtrail_evidence(control, resource_data)
                evidence.update(cloudtrail_evidence)
            
            # Direct service evidence
            if 'iam' in live_sources:
                iam_evidence = self._get_iam_evidence(control, resource_data)
                evidence.update(iam_evidence)
            
            if 's3' in live_sources:
                s3_evidence = self._get_s3_evidence(control, resource_data)
                evidence.update(s3_evidence)
            
            if 'ec2' in live_sources:
                ec2_evidence = self._get_ec2_evidence(control, resource_data)
                evidence.update(ec2_evidence)
            
            if 'rds' in live_sources:
                rds_evidence = self._get_rds_evidence(control, resource_data)
                evidence.update(rds_evidence)
            
            if 'kms' in live_sources:
                kms_evidence = self._get_kms_evidence(control, resource_data)
                evidence.update(kms_evidence)
            
            # Evaluate using rules engine
            if evidence:
                result = self.rules_engine.evaluate(pass_if, evidence)
                
                if isinstance(result, bool):
                    status = 'PASS' if result else 'FAIL'
                    reason = f"Custom evaluation: {pass_if} = {result}"
                else:
                    status = 'UNKNOWN'
                    reason = f"Custom evaluation returned non-boolean: {result}"
            else:
                status = 'UNKNOWN'
                reason = "No evidence available from custom sources"
            
            return EvaluationResult(
                status=status,
                reason=reason,
                evidence=evidence
            )
            
        except Exception as e:
            logger.error(f"Custom evaluation failed for {control_id}: {e}")
            return EvaluationResult(
                status='UNKNOWN',
                reason='Custom evaluation failed',
                error_message=str(e)
            )
    
    def _get_cloudtrail_lake_evidence(self, control: Dict[str, Any], resource_data: Dict[str, Any]) -> Dict[str, Any]:
        """Get evidence from CloudTrail Lake using saved queries"""
        try:
            evidence = {}
            control_id = control.get('id', '')
            
            # Map control IDs to CloudTrail Lake queries
            query_mapping = {
                'AC-2(2)-Temp-Emergency-Users': 'temp_user_expired_count',
                'AC-6(10)-Privilege-Escalation': 'privilege_escalation_attempts',
                'AC-2(9)-Root-Usage': 'root_usage_and_shared_creds'
            }
            
            if control_id in query_mapping:
                query_name = query_mapping[control_id]
                
                try:
                    # Execute saved query
                    response = self.cloudtrail_lake.get_query_results(
                        QueryId=query_name,
                        MaxResults=100
                    )
                    
                    evidence[f'cloudtrail_lake_{query_name}'] = {
                        'QueryId': query_name,
                        'QueryStatus': response.get('QueryStatus', 'UNKNOWN'),
                        'Results': response.get('QueryResultRows', []),
                        'ColumnNames': response.get('ColumnNames', [])
                    }
                    
                except Exception as e:
                    logger.warning(f"Failed to execute CloudTrail Lake query {query_name}: {e}")
                    evidence[f'cloudtrail_lake_{query_name}'] = {'error': str(e)}
            
            return evidence
            
        except Exception as e:
            logger.error(f"Failed to get CloudTrail Lake evidence: {e}")
            return {'cloudtrail_lake_error': str(e)}
    
    def _get_cloudtrail_evidence(self, control: Dict[str, Any], resource_data: Dict[str, Any]) -> Dict[str, Any]:
        """Get evidence from CloudTrail"""
        try:
            evidence = {}
            
            # Get CloudTrail trails
            try:
                trails_response = self.cloudtrail.describe_trails()
                evidence['cloudtrail_trails'] = trails_response.get('trailList', [])
                
            except Exception as e:
                logger.warning(f"Failed to get CloudTrail trails: {e}")
                evidence['cloudtrail_trails'] = []
            
            return evidence
            
        except Exception as e:
            logger.error(f"Failed to get CloudTrail evidence: {e}")
            return {'cloudtrail_error': str(e)}
    
    def _get_iam_evidence(self, control: Dict[str, Any], resource_data: Dict[str, Any]) -> Dict[str, Any]:
        """Get evidence from IAM"""
        try:
            evidence = {}
            
            # Get IAM users
            try:
                users_response = self.iam.list_users()
                evidence['iam_users'] = users_response.get('Users', [])
                
            except Exception as e:
                logger.warning(f"Failed to get IAM users: {e}")
                evidence['iam_users'] = []
            
            # Get IAM policies
            try:
                policies_response = self.iam.list_policies(Scope='Local')
                evidence['iam_policies'] = policies_response.get('Policies', [])
                
            except Exception as e:
                logger.warning(f"Failed to get IAM policies: {e}")
                evidence['iam_policies'] = []
            
            # Get account summary
            try:
                summary_response = self.iam.get_account_summary()
                evidence['iam_account_summary'] = summary_response.get('Summary', {})
                
            except Exception as e:
                logger.warning(f"Failed to get IAM account summary: {e}")
                evidence['iam_account_summary'] = {}
            
            return evidence
            
        except Exception as e:
            logger.error(f"Failed to get IAM evidence: {e}")
            return {'iam_error': str(e)}
    
    def _get_s3_evidence(self, control: Dict[str, Any], resource_data: Dict[str, Any]) -> Dict[str, Any]:
        """Get evidence from S3"""
        try:
            evidence = {}
            
            # Get S3 buckets
            try:
                buckets_response = self.s3.list_buckets()
                evidence['s3_buckets'] = buckets_response.get('Buckets', [])
                
            except Exception as e:
                logger.warning(f"Failed to get S3 buckets: {e}")
                evidence['s3_buckets'] = []
            
            return evidence
            
        except Exception as e:
            logger.error(f"Failed to get S3 evidence: {e}")
            return {'s3_error': str(e)}
    
    def _get_ec2_evidence(self, control: Dict[str, Any], resource_data: Dict[str, Any]) -> Dict[str, Any]:
        """Get evidence from EC2"""
        try:
            evidence = {}
            
            # Get EC2 instances
            try:
                instances_response = self.ec2.describe_instances()
                instances = []
                for reservation in instances_response.get('Reservations', []):
                    instances.extend(reservation.get('Instances', []))
                evidence['ec2_instances'] = instances
                
            except Exception as e:
                logger.warning(f"Failed to get EC2 instances: {e}")
                evidence['ec2_instances'] = []
            
            # Get EC2 volumes
            try:
                volumes_response = self.ec2.describe_volumes()
                evidence['ec2_volumes'] = volumes_response.get('Volumes', [])
                
            except Exception as e:
                logger.warning(f"Failed to get EC2 volumes: {e}")
                evidence['ec2_volumes'] = []
            
            return evidence
            
        except Exception as e:
            logger.error(f"Failed to get EC2 evidence: {e}")
            return {'ec2_error': str(e)}
    
    def _get_rds_evidence(self, control: Dict[str, Any], resource_data: Dict[str, Any]) -> Dict[str, Any]:
        """Get evidence from RDS"""
        try:
            evidence = {}
            
            # Get RDS instances
            try:
                instances_response = self.rds.describe_db_instances()
                evidence['rds_instances'] = instances_response.get('DBInstances', [])
                
            except Exception as e:
                logger.warning(f"Failed to get RDS instances: {e}")
                evidence['rds_instances'] = []
            
            return evidence
            
        except Exception as e:
            logger.error(f"Failed to get RDS evidence: {e}")
            return {'rds_error': str(e)}
    
    def _get_kms_evidence(self, control: Dict[str, Any], resource_data: Dict[str, Any]) -> Dict[str, Any]:
        """Get evidence from KMS"""
        try:
            evidence = {}
            
            # Get KMS keys
            try:
                keys_response = self.kms.list_keys()
                evidence['kms_keys'] = keys_response.get('Keys', [])
                
            except Exception as e:
                logger.warning(f"Failed to get KMS keys: {e}")
                evidence['kms_keys'] = []
            
            return evidence
            
        except Exception as e:
            logger.error(f"Failed to get KMS evidence: {e}")
            return {'kms_error': str(e)}

