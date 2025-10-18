"""
Evaluator Dispatcher - Routes control evaluation to appropriate handler (Native/Custom)
"""
import logging
from typing import Dict, Any, Optional
import boto3
from datetime import datetime

from .rules import RulesEngine
from .native import NativeEvaluator
from .custom import CustomEvaluator

logger = logging.getLogger(__name__)

class EvaluationResult:
    def __init__(self, status: str, reason: str = None, evidence: Dict[str, Any] = None, 
                 error_message: str = None, evidence_refs: list = None):
        self.status = status  # PASS, FAIL, UNKNOWN
        self.reason = reason
        self.evidence = evidence or {}
        self.error_message = error_message
        self.evidence_refs = evidence_refs or []
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            'status': self.status,
            'reason': self.reason,
            'evidence': self.evidence,
            'error_message': self.error_message,
            'evidence_refs': self.evidence_refs,
            'evaluated_at': datetime.utcnow().isoformat()
        }

class EvaluatorDispatcher:
    def __init__(self, session: boto3.Session):
        self.session = session
        self.rules_engine = RulesEngine()
        self.native_evaluator = NativeEvaluator(session)
        self.custom_evaluator = CustomEvaluator(session)
    
    def evaluate_control(self, control: Dict[str, Any], resource_data: Dict[str, Any]) -> EvaluationResult:
        """
        Evaluate a control against resource data
        
        Args:
            control: Control definition from registry
            resource_data: Current resource data
            
        Returns:
            EvaluationResult with status, reason, and evidence
        """
        try:
            control_id = control.get('id', 'unknown')
            automation_path = control.get('automation_path', 'Custom')
            pass_if = control.get('pass_if', 'true')
            live_sources = control.get('live_sources', [])
            
            logger.info(f"Evaluating control {control_id} with automation_path={automation_path}")
            
            # Route to appropriate evaluator
            if automation_path == 'Native':
                return self._evaluate_native(control, resource_data)
            elif automation_path == 'Custom':
                return self._evaluate_custom(control, resource_data)
            elif automation_path == 'Mixed':
                return self._evaluate_mixed(control, resource_data)
            else:
                # Default to custom evaluation
                return self._evaluate_custom(control, resource_data)
                
        except Exception as e:
            logger.error(f"Failed to evaluate control {control.get('id', 'unknown')}: {e}")
            return EvaluationResult(
                status='UNKNOWN',
                reason='Evaluation failed',
                error_message=str(e)
            )
    
    def _evaluate_native(self, control: Dict[str, Any], resource_data: Dict[str, Any]) -> EvaluationResult:
        """Evaluate using native AWS services (Config, Security Hub, etc.)"""
        try:
            return self.native_evaluator.evaluate(control, resource_data)
        except Exception as e:
            logger.error(f"Native evaluation failed: {e}")
            return EvaluationResult(
                status='UNKNOWN',
                reason='Native evaluation failed',
                error_message=str(e)
            )
    
    def _evaluate_custom(self, control: Dict[str, Any], resource_data: Dict[str, Any]) -> EvaluationResult:
        """Evaluate using custom logic (boto3, CloudTrail Lake, etc.)"""
        try:
            return self.custom_evaluator.evaluate(control, resource_data)
        except Exception as e:
            logger.error(f"Custom evaluation failed: {e}")
            return EvaluationResult(
                status='UNKNOWN',
                reason='Custom evaluation failed',
                error_message=str(e)
            )
    
    def _evaluate_mixed(self, control: Dict[str, Any], resource_data: Dict[str, Any]) -> EvaluationResult:
        """Evaluate using both native and custom methods"""
        try:
            # Try native first
            native_result = self.native_evaluator.evaluate(control, resource_data)
            
            # If native is conclusive, use it
            if native_result.status in ['PASS', 'FAIL']:
                return native_result
            
            # Otherwise, try custom
            custom_result = self.custom_evaluator.evaluate(control, resource_data)
            
            # Combine results
            if custom_result.status in ['PASS', 'FAIL']:
                return custom_result
            else:
                # Both are unknown, return native result with custom evidence
                return EvaluationResult(
                    status=native_result.status,
                    reason=f"Native: {native_result.reason}, Custom: {custom_result.reason}",
                    evidence={**native_result.evidence, **custom_result.evidence},
                    error_message=native_result.error_message or custom_result.error_message
                )
                
        except Exception as e:
            logger.error(f"Mixed evaluation failed: {e}")
            return EvaluationResult(
                status='UNKNOWN',
                reason='Mixed evaluation failed',
                error_message=str(e)
            )

def evaluate_control(control: Dict[str, Any], resource_data: Dict[str, Any], 
                    session: boto3.Session) -> Dict[str, Any]:
    """
    Convenience function to evaluate a control
    
    Args:
        control: Control definition
        resource_data: Resource data
        session: Boto3 session
        
    Returns:
        Evaluation result as dict
    """
    dispatcher = EvaluatorDispatcher(session)
    result = dispatcher.evaluate_control(control, resource_data)
    return result.to_dict()

