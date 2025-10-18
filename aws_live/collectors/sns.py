"""
SNS Collector - Collects SNS topics and subscriptions
"""
import boto3
import logging
from typing import Dict, Any, List

logger = logging.getLogger(__name__)

class SNSCollector:
    def __init__(self, session: boto3.Session):
        self.session = session
        self.sns = session.client('sns')
    
    def collect_all(self) -> Dict[str, Any]:
        """Collect all SNS data"""
        try:
            return {
                'sns': {
                    'topics': self._collect_topics(),
                    'subscriptions': self._collect_subscriptions()
                }
            }
        except Exception as e:
            logger.error(f"Failed to collect SNS data: {e}")
            return {'sns': {'error': str(e)}}
    
    def _collect_topics(self) -> List[Dict[str, Any]]:
        """Collect all SNS topics"""
        try:
            paginator = self.sns.get_paginator('list_topics')
            topics = []
            
            for page in paginator.paginate():
                for topic in page.get('Topics', []):
                    topic_arn = topic.get('TopicArn')
                    
                    # Get topic attributes
                    try:
                        attributes = self.sns.get_topic_attributes(TopicArn=topic_arn)
                        topic_info = {
                            'TopicArn': topic_arn,
                            'DisplayName': attributes.get('Attributes', {}).get('DisplayName'),
                            'Owner': attributes.get('Attributes', {}).get('Owner'),
                            'SubscriptionsConfirmed': int(attributes.get('Attributes', {}).get('SubscriptionsConfirmed', 0)),
                            'SubscriptionsPending': int(attributes.get('Attributes', {}).get('SubscriptionsPending', 0)),
                            'SubscriptionsDeleted': int(attributes.get('Attributes', {}).get('SubscriptionsDeleted', 0)),
                            'KmsMasterKeyId': attributes.get('Attributes', {}).get('KmsMasterKeyId'),
                            'FifoTopic': attributes.get('Attributes', {}).get('FifoTopic', 'false').lower() == 'true',
                            'ContentBasedDeduplication': attributes.get('Attributes', {}).get('ContentBasedDeduplication', 'false').lower() == 'true'
                        }
                        topics.append(topic_info)
                    except Exception as e:
                        logger.warning(f"Failed to get attributes for topic {topic_arn}: {e}")
                        topics.append({'TopicArn': topic_arn})
            
            return topics
        except Exception as e:
            logger.error(f"Failed to collect SNS topics: {e}")
            return []
    
    def _collect_subscriptions(self) -> List[Dict[str, Any]]:
        """Collect all SNS subscriptions"""
        try:
            paginator = self.sns.get_paginator('list_subscriptions')
            subscriptions = []
            
            for page in paginator.paginate():
                for subscription in page.get('Subscriptions', []):
                    subscriptions.append({
                        'SubscriptionArn': subscription.get('SubscriptionArn'),
                        'TopicArn': subscription.get('TopicArn'),
                        'Protocol': subscription.get('Protocol'),
                        'Endpoint': subscription.get('Endpoint'),
                        'Owner': subscription.get('Owner')
                    })
            
            return subscriptions
        except Exception as e:
            logger.error(f"Failed to collect SNS subscriptions: {e}")
            return []


