"""
Cost Guard - Monitors and controls AWS costs
"""
import logging
from datetime import datetime, timezone, timedelta
from typing import Dict, Any, Optional, List
import threading

logger = logging.getLogger(__name__)

class CostGuard:
    def __init__(self, 
                 daily_budget: float = 100.0,
                 hourly_budget: float = 10.0,
                 cloudtrail_lake_cost_per_query: float = 0.01,
                 config_cost_per_evaluation: float = 0.001):
        
        self.daily_budget = daily_budget
        self.hourly_budget = hourly_budget
        self.cloudtrail_lake_cost_per_query = cloudtrail_lake_cost_per_query
        self.config_cost_per_evaluation = config_cost_per_evaluation
        
        # Cost tracking
        self.daily_costs = {
            'cloudtrail_lake': 0.0,
            'config_evaluations': 0.0,
            'api_calls': 0.0,
            'storage': 0.0,
            'total': 0.0
        }
        
        self.hourly_costs = {
            'cloudtrail_lake': 0.0,
            'config_evaluations': 0.0,
            'api_calls': 0.0,
            'total': 0.0
        }
        
        # Budget alerts
        self.budget_alerts = {
            'daily_50_percent': False,
            'daily_80_percent': False,
            'daily_100_percent': False,
            'hourly_80_percent': False,
            'hourly_100_percent': False
        }
        
        # Cost history for trending
        self.cost_history = []
        
        # Metrics
        self.metrics = {
            'total_queries_blocked': 0,
            'total_evaluations_blocked': 0,
            'budget_alerts_sent': 0,
            'cost_savings': 0.0
        }
        
        self._lock = threading.Lock()
        self._last_reset = datetime.now(timezone.utc)
    
    def check_daily_budget(self) -> Dict[str, Any]:
        """Check if we're within daily budget"""
        with self._lock:
            now = datetime.now(timezone.utc)
            
            # Reset daily costs if new day
            if (now - self._last_reset).days >= 1:
                self._reset_daily_costs()
                self._last_reset = now
            
            total_cost = self.daily_costs['total']
            utilization = total_cost / self.daily_budget
            
            status = {
                'within_budget': total_cost < self.daily_budget,
                'utilization': utilization,
                'total_cost': total_cost,
                'budget': self.daily_budget,
                'remaining': self.daily_budget - total_cost,
                'cost_breakdown': self.daily_costs.copy()
            }
            
            # Check for budget alerts
            self._check_daily_budget_alerts(utilization)
            
            return status
    
    def check_hourly_budget(self) -> Dict[str, Any]:
        """Check if we're within hourly budget"""
        with self._lock:
            now = datetime.now(timezone.utc)
            
            # Reset hourly costs if new hour
            if (now - self._last_reset).hours >= 1:
                self._reset_hourly_costs()
                self._last_reset = now
            
            total_cost = self.hourly_costs['total']
            utilization = total_cost / self.hourly_budget
            
            status = {
                'within_budget': total_cost < self.hourly_budget,
                'utilization': utilization,
                'total_cost': total_cost,
                'budget': self.hourly_budget,
                'remaining': self.hourly_budget - total_cost,
                'cost_breakdown': self.hourly_costs.copy()
            }
            
            # Check for budget alerts
            self._check_hourly_budget_alerts(utilization)
            
            return status
    
    def can_run_cloudtrail_lake_query(self) -> bool:
        """Check if we can run a CloudTrail Lake query within budget"""
        with self._lock:
            daily_status = self.check_daily_budget()
            hourly_status = self.check_hourly_budget()
            
            # Check if adding this query would exceed budgets
            query_cost = self.cloudtrail_lake_cost_per_query
            
            would_exceed_daily = (
                daily_status['total_cost'] + query_cost > self.daily_budget
            )
            would_exceed_hourly = (
                hourly_status['total_cost'] + query_cost > self.hourly_budget
            )
            
            if would_exceed_daily or would_exceed_hourly:
                self.metrics['total_queries_blocked'] += 1
                logger.warning(f"CloudTrail Lake query blocked: daily_cost={daily_status['total_cost']:.2f}, hourly_cost={hourly_status['total_cost']:.2f}")
                return False
            
            return True
    
    def record_cloudtrail_lake_query(self, query_cost: float = None):
        """Record a CloudTrail Lake query cost"""
        with self._lock:
            cost = query_cost or self.cloudtrail_lake_cost_per_query
            
            self.daily_costs['cloudtrail_lake'] += cost
            self.daily_costs['total'] += cost
            self.hourly_costs['cloudtrail_lake'] += cost
            self.hourly_costs['total'] += cost
            
            # Record in history
            self._record_cost_history('cloudtrail_lake', cost)
    
    def can_run_config_evaluation(self) -> bool:
        """Check if we can run a Config evaluation within budget"""
        with self._lock:
            daily_status = self.check_daily_budget()
            hourly_status = self.check_hourly_budget()
            
            # Check if adding this evaluation would exceed budgets
            eval_cost = self.config_cost_per_evaluation
            
            would_exceed_daily = (
                daily_status['total_cost'] + eval_cost > self.daily_budget
            )
            would_exceed_hourly = (
                hourly_status['total_cost'] + eval_cost > self.hourly_budget
            )
            
            if would_exceed_daily or would_exceed_hourly:
                self.metrics['total_evaluations_blocked'] += 1
                logger.warning(f"Config evaluation blocked: daily_cost={daily_status['total_cost']:.2f}, hourly_cost={hourly_status['total_cost']:.2f}")
                return False
            
            return True
    
    def record_config_evaluation(self, eval_cost: float = None):
        """Record a Config evaluation cost"""
        with self._lock:
            cost = eval_cost or self.config_cost_per_evaluation
            
            self.daily_costs['config_evaluations'] += cost
            self.daily_costs['total'] += cost
            self.hourly_costs['config_evaluations'] += cost
            self.hourly_costs['total'] += cost
            
            # Record in history
            self._record_cost_history('config_evaluations', cost)
    
    def record_api_call(self, service: str, cost: float = 0.0001):
        """Record an API call cost"""
        with self._lock:
            self.daily_costs['api_calls'] += cost
            self.daily_costs['total'] += cost
            self.hourly_costs['api_calls'] += cost
            self.hourly_costs['total'] += cost
            
            # Record in history
            self._record_cost_history('api_calls', cost)
    
    def record_storage_cost(self, cost: float):
        """Record storage cost (S3, etc.)"""
        with self._lock:
            self.daily_costs['storage'] += cost
            self.daily_costs['total'] += cost
            
            # Record in history
            self._record_cost_history('storage', cost)
    
    def _check_daily_budget_alerts(self, utilization: float):
        """Check for daily budget alert thresholds"""
        if utilization >= 1.0 and not self.budget_alerts['daily_100_percent']:
            self.budget_alerts['daily_100_percent'] = True
            self.metrics['budget_alerts_sent'] += 1
            logger.critical(f"Daily budget exceeded: {utilization:.1%}")
            self._send_budget_alert('daily', 100, utilization)
        elif utilization >= 0.8 and not self.budget_alerts['daily_80_percent']:
            self.budget_alerts['daily_80_percent'] = True
            self.metrics['budget_alerts_sent'] += 1
            logger.warning(f"Daily budget at 80%: {utilization:.1%}")
            self._send_budget_alert('daily', 80, utilization)
        elif utilization >= 0.5 and not self.budget_alerts['daily_50_percent']:
            self.budget_alerts['daily_50_percent'] = True
            self.metrics['budget_alerts_sent'] += 1
            logger.info(f"Daily budget at 50%: {utilization:.1%}")
            self._send_budget_alert('daily', 50, utilization)
    
    def _check_hourly_budget_alerts(self, utilization: float):
        """Check for hourly budget alert thresholds"""
        if utilization >= 1.0 and not self.budget_alerts['hourly_100_percent']:
            self.budget_alerts['hourly_100_percent'] = True
            self.metrics['budget_alerts_sent'] += 1
            logger.critical(f"Hourly budget exceeded: {utilization:.1%}")
            self._send_budget_alert('hourly', 100, utilization)
        elif utilization >= 0.8 and not self.budget_alerts['hourly_80_percent']:
            self.budget_alerts['hourly_80_percent'] = True
            self.metrics['budget_alerts_sent'] += 1
            logger.warning(f"Hourly budget at 80%: {utilization:.1%}")
            self._send_budget_alert('hourly', 80, utilization)
    
    def _send_budget_alert(self, period: str, threshold: int, utilization: float):
        """Send budget alert (placeholder for actual alerting)"""
        # TODO: Integrate with actual alerting system (SNS, etc.)
        logger.info(f"Budget alert: {period} budget at {threshold}% ({utilization:.1%})")
    
    def _record_cost_history(self, category: str, cost: float):
        """Record cost in history for trending"""
        now = datetime.now(timezone.utc)
        
        # Find or create entry for this hour
        hour_key = now.replace(minute=0, second=0, microsecond=0)
        
        # Find existing entry
        entry = None
        for hist_entry in self.cost_history:
            if hist_entry['hour'] == hour_key.isoformat():
                entry = hist_entry
                break
        
        if not entry:
            entry = {
                'hour': hour_key.isoformat(),
                'cloudtrail_lake': 0.0,
                'config_evaluations': 0.0,
                'api_calls': 0.0,
                'storage': 0.0,
                'total': 0.0
            }
            self.cost_history.append(entry)
        
        # Update entry
        entry[category] += cost
        entry['total'] += cost
        
        # Keep only last 24 hours
        cutoff = now - timedelta(hours=24)
        self.cost_history = [
            e for e in self.cost_history
            if datetime.fromisoformat(e['hour'].replace('Z', '+00:00')) > cutoff
        ]
    
    def _reset_daily_costs(self):
        """Reset daily costs"""
        self.daily_costs = {
            'cloudtrail_lake': 0.0,
            'config_evaluations': 0.0,
            'api_calls': 0.0,
            'storage': 0.0,
            'total': 0.0
        }
        
        # Reset daily alerts
        self.budget_alerts['daily_50_percent'] = False
        self.budget_alerts['daily_80_percent'] = False
        self.budget_alerts['daily_100_percent'] = False
        
        logger.info("Daily costs reset")
    
    def _reset_hourly_costs(self):
        """Reset hourly costs"""
        self.hourly_costs = {
            'cloudtrail_lake': 0.0,
            'config_evaluations': 0.0,
            'api_calls': 0.0,
            'total': 0.0
        }
        
        # Reset hourly alerts
        self.budget_alerts['hourly_80_percent'] = False
        self.budget_alerts['hourly_100_percent'] = False
        
        logger.info("Hourly costs reset")
    
    def get_cost_trends(self) -> Dict[str, Any]:
        """Get cost trends over time"""
        with self._lock:
            if not self.cost_history:
                return {'trends': [], 'message': 'No cost history available'}
            
            # Calculate trends
            trends = []
            for i in range(1, len(self.cost_history)):
                prev = self.cost_history[i-1]
                curr = self.cost_history[i]
                
                trend = {
                    'hour': curr['hour'],
                    'total_cost': curr['total'],
                    'change': curr['total'] - prev['total'],
                    'change_percent': (
                        (curr['total'] - prev['total']) / max(prev['total'], 0.01) * 100
                    ),
                    'breakdown': {
                        'cloudtrail_lake': curr['cloudtrail_lake'],
                        'config_evaluations': curr['config_evaluations'],
                        'api_calls': curr['api_calls'],
                        'storage': curr['storage']
                    }
                }
                trends.append(trend)
            
            return {
                'trends': trends,
                'total_hours': len(self.cost_history),
                'timestamp': datetime.now(timezone.utc).isoformat()
            }
    
    def get_metrics(self) -> Dict[str, Any]:
        """Get cost guard metrics"""
        with self._lock:
            daily_status = self.check_daily_budget()
            hourly_status = self.check_hourly_budget()
            
            return {
                'metrics': self.metrics.copy(),
                'daily_status': daily_status,
                'hourly_status': hourly_status,
                'budget_alerts': self.budget_alerts.copy(),
                'cost_history_length': len(self.cost_history),
                'timestamp': datetime.now(timezone.utc).isoformat()
            }
    
    def update_budgets(self, daily_budget: float = None, hourly_budget: float = None):
        """Update budget limits"""
        with self._lock:
            if daily_budget is not None:
                self.daily_budget = daily_budget
                logger.info(f"Daily budget updated to ${daily_budget:.2f}")
            
            if hourly_budget is not None:
                self.hourly_budget = hourly_budget
                logger.info(f"Hourly budget updated to ${hourly_budget:.2f}")
    
    def get_recommendations(self) -> List[str]:
        """Get cost optimization recommendations"""
        recommendations = []
        
        with self._lock:
            daily_utilization = self.daily_costs['total'] / self.daily_budget
            hourly_utilization = self.hourly_costs['total'] / self.hourly_budget
            
            if daily_utilization > 0.8:
                recommendations.append("Consider reducing CloudTrail Lake query frequency")
                recommendations.append("Implement more aggressive caching for Config evaluations")
            
            if hourly_utilization > 0.8:
                recommendations.append("Implement rate limiting for API calls")
                recommendations.append("Consider batching multiple evaluations")
            
            if self.daily_costs['cloudtrail_lake'] > self.daily_costs['config_evaluations'] * 2:
                recommendations.append("CloudTrail Lake queries are expensive - consider optimizing query patterns")
            
            if self.metrics['total_queries_blocked'] > 10:
                recommendations.append("Many queries blocked - consider increasing budget or optimizing queries")
        
        return recommendations

