"""
Backpressure Manager - Handles system load and throttling
"""
import time
import logging
from datetime import datetime, timezone
from typing import Dict, Any, Optional
import threading
from collections import deque

logger = logging.getLogger(__name__)

class BackpressureManager:
    def __init__(self, max_queue_depth: int = 1000, 
                 max_concurrent_evaluations: int = 10,
                 lake_query_budget_per_hour: int = 100):
        self.max_queue_depth = max_queue_depth
        self.max_concurrent_evaluations = max_concurrent_evaluations
        self.lake_query_budget_per_hour = lake_query_budget_per_hour
        
        # Current state
        self.current_queue_depth = 0
        self.current_evaluations = 0
        self.lake_queries_this_hour = 0
        self.hour_start_time = datetime.now(timezone.utc)
        
        # Rate limiting
        self.rate_limits = {
            'ec2_describe': {'tokens': 100, 'refill_rate': 10, 'last_refill': time.time()},
            'iam_list': {'tokens': 50, 'refill_rate': 5, 'last_refill': time.time()},
            's3_list': {'tokens': 200, 'refill_rate': 20, 'last_refill': time.time()},
            'config_describe': {'tokens': 30, 'refill_rate': 3, 'last_refill': time.time()}
        }
        
        # Metrics
        self.metrics = {
            'total_requests': 0,
            'throttled_requests': 0,
            'backpressure_activations': 0,
            'lake_query_cost': 0.0
        }
        
        self._lock = threading.Lock()
    
    def check_queue_depth(self) -> bool:
        """Check if queue depth is within limits"""
        with self._lock:
            return self.current_queue_depth < self.max_queue_depth
    
    def update_queue_depth(self, depth: int):
        """Update current queue depth"""
        with self._lock:
            self.current_queue_depth = depth
            
            # Activate backpressure if needed
            if depth > self.max_queue_depth * 0.8:  # 80% threshold
                self._activate_backpressure()
    
    def check_concurrent_evaluations(self) -> bool:
        """Check if we can start a new evaluation"""
        with self._lock:
            return self.current_evaluations < self.max_concurrent_evaluations
    
    def start_evaluation(self) -> bool:
        """Start a new evaluation (returns True if allowed)"""
        with self._lock:
            if self.current_evaluations < self.max_concurrent_evaluations:
                self.current_evaluations += 1
                return True
            return False
    
    def end_evaluation(self):
        """End an evaluation"""
        with self._lock:
            if self.current_evaluations > 0:
                self.current_evaluations -= 1
    
    def check_lake_query_budget(self) -> bool:
        """Check if we can run a CloudTrail Lake query"""
        with self._lock:
            # Reset hourly budget if needed
            now = datetime.now(timezone.utc)
            if (now - self.hour_start_time).total_seconds() >= 3600:
                self.lake_queries_this_hour = 0
                self.hour_start_time = now
            
            return self.lake_queries_this_hour < self.lake_query_budget_per_hour
    
    def consume_lake_query_budget(self, cost: float = 1.0):
        """Consume CloudTrail Lake query budget"""
        with self._lock:
            self.lake_queries_this_hour += int(cost)
            self.metrics['lake_query_cost'] += cost
    
    def check_rate_limit(self, service: str) -> bool:
        """Check if we can make a request to a service (token bucket)"""
        with self._lock:
            if service not in self.rate_limits:
                return True  # No rate limit for unknown services
            
            limit = self.rate_limits[service]
            now = time.time()
            
            # Refill tokens based on time passed
            time_passed = now - limit['last_refill']
            tokens_to_add = time_passed * limit['refill_rate']
            limit['tokens'] = min(limit['tokens'] + tokens_to_add, limit['refill_rate'] * 10)  # Max 10x refill rate
            limit['last_refill'] = now
            
            if limit['tokens'] >= 1:
                limit['tokens'] -= 1
                return True
            else:
                return False
    
    def _activate_backpressure(self):
        """Activate backpressure measures"""
        with self._lock:
            self.metrics['backpressure_activations'] += 1
            logger.warning(f"Backpressure activated: queue_depth={self.current_queue_depth}, max={self.max_queue_depth}")
            
            # Reduce Lake query frequency
            self.lake_query_budget_per_hour = max(10, self.lake_query_budget_per_hour // 2)
            
            # Reduce concurrent evaluations
            self.max_concurrent_evaluations = max(2, self.max_concurrent_evaluations // 2)
    
    def deactivate_backpressure(self):
        """Deactivate backpressure measures"""
        with self._lock:
            logger.info("Deactivating backpressure measures")
            
            # Restore original limits
            self.lake_query_budget_per_hour = 100
            self.max_concurrent_evaluations = 10
    
    def get_system_status(self) -> Dict[str, Any]:
        """Get current system status"""
        with self._lock:
            return {
                'queue_depth': {
                    'current': self.current_queue_depth,
                    'max': self.max_queue_depth,
                    'utilization': self.current_queue_depth / self.max_queue_depth
                },
                'concurrent_evaluations': {
                    'current': self.current_evaluations,
                    'max': self.max_concurrent_evaluations,
                    'utilization': self.current_evaluations / self.max_concurrent_evaluations
                },
                'lake_queries': {
                    'used_this_hour': self.lake_queries_this_hour,
                    'budget_per_hour': self.lake_query_budget_per_hour,
                    'utilization': self.lake_queries_this_hour / self.lake_query_budget_per_hour
                },
                'rate_limits': {
                    service: {
                        'tokens': limit['tokens'],
                        'refill_rate': limit['refill_rate']
                    } for service, limit in self.rate_limits.items()
                },
                'metrics': self.metrics.copy(),
                'timestamp': datetime.now(timezone.utc).isoformat()
            }
    
    def should_throttle(self) -> bool:
        """Determine if we should throttle requests"""
        with self._lock:
            # Throttle if any critical metric is high
            queue_utilization = self.current_queue_depth / self.max_queue_depth
            eval_utilization = self.current_evaluations / self.max_concurrent_evaluations
            lake_utilization = self.lake_queries_this_hour / self.lake_query_budget_per_hour
            
            return (queue_utilization > 0.8 or 
                   eval_utilization > 0.8 or 
                   lake_utilization > 0.8)
    
    def get_throttle_delay(self) -> float:
        """Get recommended throttle delay in seconds"""
        with self._lock:
            if not self.should_throttle():
                return 0.0
            
            # Calculate delay based on utilization
            queue_utilization = self.current_queue_depth / self.max_queue_depth
            eval_utilization = self.current_evaluations / self.max_concurrent_evaluations
            lake_utilization = self.lake_queries_this_hour / self.lake_query_budget_per_hour
            
            max_utilization = max(queue_utilization, eval_utilization, lake_utilization)
            
            # Exponential backoff: 1s, 2s, 4s, 8s, 16s max
            delay = min(16.0, 2 ** (max_utilization * 4))
            
            return delay
    
    def record_request(self, service: str, success: bool = True):
        """Record a request for metrics"""
        with self._lock:
            self.metrics['total_requests'] += 1
            if not success:
                self.metrics['throttled_requests'] += 1

