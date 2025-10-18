"""
Native Evaluator - Evaluates controls using native AWS services (Config, Security Hub, etc.)
"""
import logging
from typing import Dict, Any, Optional
import boto3
from datetime import datetime, timedelta

from .rules import RulesEngine

logger = logging.getLogger(__name__)

class NativeEvaluator:
    def __init__(self, session: boto3.Session):
        self.session = session
        self.rules_engine = RulesEngine()
        self.config = session.client('config')
        self.securityhub = session.client('securityhub')
        self.guardduty = session.client('guardduty')
        self.inspector = session.client('inspector2')
    
    def evaluate(self, control: Dict[str, Any], resource_data: Dict[str, Any]) -> 'EvaluationResult':
        """
        Evaluate control using native AWS services
        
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
            
            # AWS Config evidence
            if 'config' in live_sources:
                config_evidence = self._get_config_evidence(control, resource_data)
                evidence.update(config_evidence)
            
            # Security Hub evidence
            if 'securityhub' in live_sources:
                securityhub_evidence = self._get_securityhub_evidence(control, resource_data)
                evidence.update(securityhub_evidence)
            
            # GuardDuty evidence
            if 'guardduty' in live_sources:
                guardduty_evidence = self._get_guardduty_evidence(control, resource_data)
                evidence.update(guardduty_evidence)
            
            # Inspector evidence
            if 'inspector' in live_sources:
                inspector_evidence = self._get_inspector_evidence(control, resource_data)
                evidence.update(inspector_evidence)
            
            # Evaluate using rules engine
            if evidence:
                result = self.rules_engine.evaluate(pass_if, evidence)
                
                if isinstance(result, bool):
                    status = 'PASS' if result else 'FAIL'
                    reason = f"Native evaluation: {pass_if} = {result}"
                else:
                    status = 'UNKNOWN'
                    reason = f"Native evaluation returned non-boolean: {result}"
            else:
                status = 'UNKNOWN'
                reason = "No evidence available from native sources"
            
            return EvaluationResult(
                status=status,
                reason=reason,
                evidence=evidence
            )
            
        except Exception as e:
            logger.error(f"Native evaluation failed for {control_id}: {e}")
            return EvaluationResult(
                status='UNKNOWN',
                reason='Native evaluation failed',
                error_message=str(e)
            )
    
    def _get_config_evidence(self, control: Dict[str, Any], resource_data: Dict[str, Any]) -> Dict[str, Any]:
        """Get evidence from AWS Config"""
        try:
            evidence = {}
            
            # Get Config rules compliance
            native_signals = control.get('native_signals', [])
            for signal in native_signals:
                if 'config_rule' in signal:
                    rule_name = signal['config_rule']
                    
                    try:
                        response = self.config.describe_config_rules(
                            ConfigRuleNames=[rule_name]
                        )
                        
                        if response['ConfigRules']:
                            rule = response['ConfigRules'][0]
                            evidence[f'config_rule_{rule_name}'] = {
                                'ConfigRuleName': rule['ConfigRuleName'],
                                'ConfigRuleState': rule['ConfigRuleState'],
                                'Source': rule.get('Source', {}),
                                'Scope': rule.get('Scope', {}),
                                'InputParameters': rule.get('InputParameters', ''),
                                'MaximumExecutionFrequency': rule.get('MaximumExecutionFrequency'),
                                'ConfigRuleArn': rule['ConfigRuleArn'],
                                'CreatedBy': rule.get('CreatedBy', ''),
                                'EvaluationModes': rule.get('EvaluationModes', {}),
                                'Description': rule.get('Description', ''),
                                'ConfigRuleId': rule['ConfigRuleId']
                            }
                            
                            # Get compliance details
                            try:
                                compliance_response = self.config.get_compliance_details_by_config_rule(
                                    ConfigRuleName=rule_name,
                                    ComplianceTypes=['COMPLIANT', 'NON_COMPLIANT', 'NOT_APPLICABLE']
                                )
                                
                                evidence[f'config_rule_{rule_name}']['ComplianceDetails'] = compliance_response.get('EvaluationResults', [])
                                
                            except Exception as e:
                                logger.warning(f"Failed to get compliance details for {rule_name}: {e}")
                                evidence[f'config_rule_{rule_name}']['ComplianceDetails'] = []
                    
                    except Exception as e:
                        logger.warning(f"Failed to get Config rule {rule_name}: {e}")
                        evidence[f'config_rule_{rule_name}'] = {'error': str(e)}
            
            # Get Config recorder status
            try:
                recorders_response = self.config.describe_configuration_recorders()
                evidence['config_recorders'] = recorders_response.get('ConfigurationRecorders', [])
            except Exception as e:
                logger.warning(f"Failed to get Config recorders: {e}")
                evidence['config_recorders'] = []
            
            return evidence
            
        except Exception as e:
            logger.error(f"Failed to get Config evidence: {e}")
            return {'config_error': str(e)}
    
    def _get_securityhub_evidence(self, control: Dict[str, Any], resource_data: Dict[str, Any]) -> Dict[str, Any]:
        """Get evidence from Security Hub"""
        try:
            evidence = {}
            
            # Get Security Hub findings
            try:
                findings_response = self.securityhub.get_findings(
                    Filters={
                        'RecordState': [{'Value': 'ACTIVE', 'Comparison': 'EQUALS'}],
                        'CreatedAt': [{
                            'Start': (datetime.utcnow() - timedelta(days=7)).isoformat() + 'Z',
                            'End': datetime.utcnow().isoformat() + 'Z'
                        }]
                    },
                    MaxResults=100
                )
                
                evidence['securityhub_findings'] = findings_response.get('Findings', [])
                
            except Exception as e:
                logger.warning(f"Failed to get Security Hub findings: {e}")
                evidence['securityhub_findings'] = []
            
            # Get Security Hub standards
            try:
                standards_response = self.securityhub.get_enabled_standards()
                evidence['securityhub_standards'] = standards_response.get('StandardsSubscriptions', [])
                
            except Exception as e:
                logger.warning(f"Failed to get Security Hub standards: {e}")
                evidence['securityhub_standards'] = []
            
            return evidence
            
        except Exception as e:
            logger.error(f"Failed to get Security Hub evidence: {e}")
            return {'securityhub_error': str(e)}
    
    def _get_guardduty_evidence(self, control: Dict[str, Any], resource_data: Dict[str, Any]) -> Dict[str, Any]:
        """Get evidence from GuardDuty"""
        try:
            evidence = {}
            
            # Get GuardDuty detectors
            try:
                detectors_response = self.guardduty.list_detectors()
                detector_ids = detectors_response.get('DetectorIds', [])
                
                evidence['guardduty_detectors'] = []
                for detector_id in detector_ids:
                    try:
                        detector_response = self.guardduty.get_detector(DetectorId=detector_id)
                        evidence['guardduty_detectors'].append({
                            'DetectorId': detector_id,
                            'Status': detector_response.get('Status', 'UNKNOWN'),
                            'CreatedAt': detector_response.get('CreatedAt', ''),
                            'ServiceRole': detector_response.get('ServiceRole', ''),
                            'FindingPublishingFrequency': detector_response.get('FindingPublishingFrequency', ''),
                            'DataSources': detector_response.get('DataSources', {})
                        })
                    except Exception as e:
                        logger.warning(f"Failed to get GuardDuty detector {detector_id}: {e}")
                
            except Exception as e:
                logger.warning(f"Failed to get GuardDuty detectors: {e}")
                evidence['guardduty_detectors'] = []
            
            return evidence
            
        except Exception as e:
            logger.error(f"Failed to get GuardDuty evidence: {e}")
            return {'guardduty_error': str(e)}
    
    def _get_inspector_evidence(self, control: Dict[str, Any], resource_data: Dict[str, Any]) -> Dict[str, Any]:
        """Get evidence from Inspector"""
        try:
            evidence = {}
            
            # Get Inspector assessments
            try:
                assessments_response = self.inspector.list_assessments()
                evidence['inspector_assessments'] = assessments_response.get('assessmentArns', [])
                
            except Exception as e:
                logger.warning(f"Failed to get Inspector assessments: {e}")
                evidence['inspector_assessments'] = []
            
            return evidence
            
        except Exception as e:
            logger.error(f"Failed to get Inspector evidence: {e}")
            return {'inspector_error': str(e)}

