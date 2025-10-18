"""
Health Dashboard - Shows system health metrics and monitoring
"""
import argparse
import json
import sys
import os
from datetime import datetime, timedelta
from typing import Dict, Any, List, Optional
import logging
import boto3

# Add the parent directory to the path
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from storage.state import StateStorage

logger = logging.getLogger(__name__)

class HealthDashboard:
    def __init__(self, database_url: str, region: str = 'us-east-1'):
        self.state_storage = StateStorage(database_url)
        self.region = region
        self.session = boto3.Session(region_name=region)
        self.cloudwatch = self.session.client('cloudwatch')
        self.sqs = self.session.client('sqs')
        self.eventbridge = self.session.client('events')
    
    def get_queue_health(self) -> Dict[str, Any]:
        """Get SQS queue health metrics"""
        try:
            # Get queue attributes
            response = self.sqs.get_queue_attributes(
                QueueUrl='https://sqs.us-east-1.amazonaws.com/123456789012/aws-live-events',  # Update with actual URL
                AttributeNames=['All']
            )
            
            attributes = response['Attributes']
            
            return {
                'queue_name': 'aws-live-events',
                'approximate_number_of_messages': int(attributes.get('ApproximateNumberOfMessages', 0)),
                'approximate_number_of_messages_not_visible': int(attributes.get('ApproximateNumberOfMessagesNotVisible', 0)),
                'approximate_number_of_messages_delayed': int(attributes.get('ApproximateNumberOfMessagesDelayed', 0)),
                'visibility_timeout_seconds': int(attributes.get('VisibilityTimeoutSeconds', 0)),
                'message_retention_period_seconds': int(attributes.get('MessageRetentionPeriod', 0)),
                'created_timestamp': attributes.get('CreatedTimestamp', ''),
                'last_modified_timestamp': attributes.get('LastModifiedTimestamp', '')
            }
            
        except Exception as e:
            logger.error(f"Failed to get queue health: {e}")
            return {'error': str(e)}
    
    def get_event_processing_metrics(self) -> Dict[str, Any]:
        """Get event processing metrics from CloudWatch"""
        try:
            end_time = datetime.utcnow()
            start_time = end_time - timedelta(hours=1)
            
            # Get queue depth metrics
            queue_depth_response = self.cloudwatch.get_metric_statistics(
                Namespace='AWS/SQS',
                MetricName='ApproximateNumberOfVisibleMessages',
                Dimensions=[
                    {
                        'Name': 'QueueName',
                        'Value': 'aws-live-events'
                    }
                ],
                StartTime=start_time,
                EndTime=end_time,
                Period=300,  # 5 minutes
                Statistics=['Average', 'Maximum']
            )
            
            # Get DLQ depth metrics
            dlq_depth_response = self.cloudwatch.get_metric_statistics(
                Namespace='AWS/SQS',
                MetricName='ApproximateNumberOfVisibleMessages',
                Dimensions=[
                    {
                        'Name': 'QueueName',
                        'Value': 'aws-live-events-dlq'
                    }
                ],
                StartTime=start_time,
                EndTime=end_time,
                Period=300,
                Statistics=['Average', 'Maximum']
            )
            
            # Calculate averages
            queue_depth_avg = 0
            if queue_depth_response['Datapoints']:
                queue_depth_avg = sum(dp['Average'] for dp in queue_depth_response['Datapoints']) / len(queue_depth_response['Datapoints'])
            
            dlq_depth_avg = 0
            if dlq_depth_response['Datapoints']:
                dlq_depth_avg = sum(dp['Average'] for dp in dlq_depth_response['Datapoints']) / len(dlq_depth_response['Datapoints'])
            
            return {
                'queue_depth_average': round(queue_depth_avg, 2),
                'queue_depth_maximum': max([dp['Maximum'] for dp in queue_depth_response['Datapoints']]) if queue_depth_response['Datapoints'] else 0,
                'dlq_depth_average': round(dlq_depth_avg, 2),
                'dlq_depth_maximum': max([dp['Maximum'] for dp in dlq_depth_response['Datapoints']]) if dlq_depth_response['Datapoints'] else 0,
                'time_range': f"{start_time.isoformat()} to {end_time.isoformat()}"
            }
            
        except Exception as e:
            logger.error(f"Failed to get event processing metrics: {e}")
            return {'error': str(e)}
    
    def get_eventbridge_health(self) -> Dict[str, Any]:
        """Get EventBridge rule health"""
        try:
            rules = [
                'aws-live-config-events',
                'aws-live-securityhub-events',
                'aws-live-cloudtrail-events',
                'aws-live-cloudtrail-lake-schedule'
            ]
            
            rule_status = {}
            for rule_name in rules:
                try:
                    response = self.eventbridge.describe_rule(Name=rule_name)
                    rule_status[rule_name] = {
                        'state': response.get('State', 'UNKNOWN'),
                        'description': response.get('Description', ''),
                        'schedule_expression': response.get('ScheduleExpression', ''),
                        'created_date': response.get('CreatedDate', ''),
                        'last_modified_date': response.get('LastModifiedDate', '')
                    }
                except Exception as e:
                    rule_status[rule_name] = {'error': str(e)}
            
            return rule_status
            
        except Exception as e:
            logger.error(f"Failed to get EventBridge health: {e}")
            return {'error': str(e)}
    
    def get_database_health(self) -> Dict[str, Any]:
        """Get database health metrics"""
        try:
            summary = self.state_storage.get_findings_summary()
            
            # Get recent findings count
            recent_findings = 0
            for control_id in summary.get('by_control', {}).keys():
                findings = self.state_storage.get_findings_by_control(control_id)
                recent_findings += len([f for f in findings if 
                    datetime.fromisoformat(f['evaluated_at'].replace('Z', '+00:00')) > 
                    datetime.utcnow() - timedelta(hours=1)])
            
            return {
                'total_resources': summary.get('total_resources', 0),
                'total_findings': summary.get('total_findings', 0),
                'recent_findings_1h': recent_findings,
                'last_updated': summary.get('generated_at', 'Unknown'),
                'status': 'healthy' if recent_findings > 0 else 'stale'
            }
            
        except Exception as e:
            logger.error(f"Failed to get database health: {e}")
            return {'error': str(e), 'status': 'error'}
    
    def get_error_rates(self) -> Dict[str, Any]:
        """Get error rates from recent findings"""
        try:
            # Get all findings from last 24 hours
            all_findings = []
            summary = self.state_storage.get_findings_summary()
            
            for control_id in summary.get('by_control', {}).keys():
                findings = self.state_storage.get_findings_by_control(control_id)
                recent_findings = [f for f in findings if 
                    datetime.fromisoformat(f['evaluated_at'].replace('Z', '+00:00')) > 
                    datetime.utcnow() - timedelta(hours=24)]
                all_findings.extend(recent_findings)
            
            if not all_findings:
                return {'error_rate': 0, 'unknown_rate': 0, 'total_findings': 0}
            
            error_count = len([f for f in all_findings if f['status'] == 'UNKNOWN' and f.get('error_message')])
            unknown_count = len([f for f in all_findings if f['status'] == 'UNKNOWN'])
            total_count = len(all_findings)
            
            return {
                'error_rate': round((error_count / total_count * 100), 2),
                'unknown_rate': round((unknown_count / total_count * 100), 2),
                'total_findings': total_count,
                'error_count': error_count,
                'unknown_count': unknown_count
            }
            
        except Exception as e:
            logger.error(f"Failed to get error rates: {e}")
            return {'error': str(e)}
    
    def get_system_health_score(self) -> Dict[str, Any]:
        """Calculate overall system health score"""
        try:
            # Get all metrics
            queue_health = self.get_queue_health()
            event_metrics = self.get_event_processing_metrics()
            database_health = self.get_database_health()
            error_rates = self.get_error_rates()
            
            # Calculate health score (0-100)
            score = 100
            
            # Queue health (30% weight)
            if 'error' not in queue_health:
                queue_depth = queue_health.get('approximate_number_of_messages', 0)
                if queue_depth > 100:
                    score -= 15
                elif queue_depth > 50:
                    score -= 10
                elif queue_depth > 10:
                    score -= 5
            else:
                score -= 30
            
            # Event processing (25% weight)
            if 'error' not in event_metrics:
                dlq_depth = event_metrics.get('dlq_depth_average', 0)
                if dlq_depth > 0:
                    score -= 25
                elif dlq_depth > 0:
                    score -= 10
            else:
                score -= 25
            
            # Database health (25% weight)
            if database_health.get('status') == 'error':
                score -= 25
            elif database_health.get('status') == 'stale':
                score -= 15
            
            # Error rates (20% weight)
            if 'error' not in error_rates:
                error_rate = error_rates.get('error_rate', 0)
                unknown_rate = error_rates.get('unknown_rate', 0)
                
                if error_rate > 20:
                    score -= 20
                elif error_rate > 10:
                    score -= 15
                elif error_rate > 5:
                    score -= 10
                
                if unknown_rate > 50:
                    score -= 10
                elif unknown_rate > 30:
                    score -= 5
            else:
                score -= 20
            
            # Ensure score is between 0 and 100
            score = max(0, min(100, score))
            
            # Determine health status
            if score >= 90:
                status = 'excellent'
            elif score >= 80:
                status = 'good'
            elif score >= 70:
                status = 'fair'
            elif score >= 50:
                status = 'poor'
            else:
                status = 'critical'
            
            return {
                'score': score,
                'status': status,
                'timestamp': datetime.utcnow().isoformat(),
                'components': {
                    'queue_health': queue_health,
                    'event_metrics': event_metrics,
                    'database_health': database_health,
                    'error_rates': error_rates
                }
            }
            
        except Exception as e:
            logger.error(f"Failed to calculate health score: {e}")
            return {
                'score': 0,
                'status': 'error',
                'error': str(e),
                'timestamp': datetime.utcnow().isoformat()
            }
    
    def display_health_dashboard(self):
        """Display the health dashboard"""
        print("=" * 80)
        print("AWS LIVE COMPLIANCE - HEALTH DASHBOARD")
        print("=" * 80)
        print(f"Generated: {datetime.utcnow().isoformat()}")
        print()
        
        # Overall health score
        health_score = self.get_system_health_score()
        score = health_score['score']
        status = health_score['status']
        
        status_icon = "🟢" if status in ['excellent', 'good'] else "🟡" if status in ['fair'] else "🔴"
        
        print(f"OVERALL HEALTH: {status_icon} {score}/100 ({status.upper()})")
        print("-" * 40)
        print()
        
        # Queue health
        queue_health = health_score['components']['queue_health']
        print("SQS QUEUE HEALTH:")
        print("-" * 40)
        if 'error' in queue_health:
            print(f"❌ Error: {queue_health['error']}")
        else:
            print(f"Queue: {queue_health['queue_name']}")
            print(f"Messages: {queue_health['approximate_number_of_messages']}")
            print(f"Processing: {queue_health['approximate_number_of_messages_not_visible']}")
            print(f"Delayed: {queue_health['approximate_number_of_messages_delayed']}")
        print()
        
        # Event processing metrics
        event_metrics = health_score['components']['event_metrics']
        print("EVENT PROCESSING METRICS:")
        print("-" * 40)
        if 'error' in event_metrics:
            print(f"❌ Error: {event_metrics['error']}")
        else:
            print(f"Queue Depth (avg): {event_metrics['queue_depth_average']}")
            print(f"Queue Depth (max): {event_metrics['queue_depth_maximum']}")
            print(f"DLQ Depth (avg): {event_metrics['dlq_depth_average']}")
            print(f"DLQ Depth (max): {event_metrics['dlq_depth_maximum']}")
        print()
        
        # Database health
        database_health = health_score['components']['database_health']
        print("DATABASE HEALTH:")
        print("-" * 40)
        if 'error' in database_health:
            print(f"❌ Error: {database_health['error']}")
        else:
            print(f"Total Resources: {database_health['total_resources']}")
            print(f"Total Findings: {database_health['total_findings']}")
            print(f"Recent Findings (1h): {database_health['recent_findings_1h']}")
            print(f"Status: {database_health['status']}")
            print(f"Last Updated: {database_health['last_updated']}")
        print()
        
        # Error rates
        error_rates = health_score['components']['error_rates']
        print("ERROR RATES (24h):")
        print("-" * 40)
        if 'error' in error_rates:
            print(f"❌ Error: {error_rates['error']}")
        else:
            print(f"Error Rate: {error_rates['error_rate']}%")
            print(f"Unknown Rate: {error_rates['unknown_rate']}%")
            print(f"Total Findings: {error_rates['total_findings']}")
            print(f"Error Count: {error_rates['error_count']}")
            print(f"Unknown Count: {error_rates['unknown_count']}")
        print()
        
        # EventBridge health
        eventbridge_health = self.get_eventbridge_health()
        print("EVENTBRIDGE RULES:")
        print("-" * 40)
        if 'error' in eventbridge_health:
            print(f"❌ Error: {eventbridge_health['error']}")
        else:
            for rule_name, rule_info in eventbridge_health.items():
                if 'error' in rule_info:
                    print(f"❌ {rule_name}: {rule_info['error']}")
                else:
                    state_icon = "🟢" if rule_info['state'] == 'ENABLED' else "🔴"
                    print(f"{state_icon} {rule_name}: {rule_info['state']}")
        print()
    
    def export_health_data(self, output_file: str):
        """Export health data to JSON"""
        health_score = self.get_system_health_score()
        
        with open(output_file, 'w') as f:
            json.dump(health_score, f, indent=2, default=str)
        
        print(f"Health data exported to {output_file}")

def main():
    parser = argparse.ArgumentParser(description='AWS Live Compliance Health Dashboard')
    parser.add_argument('--database-url', required=True, help='PostgreSQL connection string')
    parser.add_argument('--region', default='us-east-1', help='AWS region')
    parser.add_argument('--export', help='Export data to JSON file')
    
    args = parser.parse_args()
    
    # Configure logging
    logging.basicConfig(level=logging.INFO)
    
    try:
        dashboard = HealthDashboard(args.database_url, args.region)
        
        if args.export:
            dashboard.export_health_data(args.export)
        else:
            dashboard.display_health_dashboard()
            
    except Exception as e:
        print(f"Error: {e}")
        sys.exit(1)

if __name__ == '__main__':
    main()

