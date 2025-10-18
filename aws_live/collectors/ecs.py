"""
ECS Collector - Collects ECS service and task data
"""
import boto3
import logging
from typing import Dict, Any, List

logger = logging.getLogger(__name__)

class ECSCollector:
    def __init__(self, session: boto3.Session):
        self.session = session
        self.ecs = session.client('ecs')
    
    def collect_all(self) -> Dict[str, Any]:
        """Collect all ECS data"""
        try:
            return {
                'ecs': {
                    'services': self._collect_services(),
                    'tasks': self._collect_tasks(),
                    'clusters': self._collect_clusters()
                }
            }
        except Exception as e:
            logger.error(f"Failed to collect ECS data: {e}")
            return {'ecs': {'error': str(e)}}
    
    def _collect_services(self) -> List[Dict[str, Any]]:
        """Collect ECS services"""
        try:
            # List all clusters first
            clusters_response = self.ecs.list_clusters()
            services = []
            
            for cluster_arn in clusters_response.get('clusterArns', []):
                try:
                    # List services in each cluster
                    services_response = self.ecs.list_services(cluster=cluster_arn)
                    
                    for service_arn in services_response.get('serviceArns', []):
                        try:
                            # Get detailed service info
                            service_detail = self.ecs.describe_services(
                                cluster=cluster_arn,
                                services=[service_arn]
                            )
                            
                            for service in service_detail.get('services', []):
                                services.append({
                                    'serviceArn': service['serviceArn'],
                                    'serviceName': service['serviceName'],
                                    'clusterArn': service['clusterArn'],
                                    'status': service['status'],
                                    'desiredCount': service['desiredCount'],
                                    'runningCount': service['runningCount'],
                                    'pendingCount': service['pendingCount'],
                                    'launchType': service['launchType'],
                                    'platformVersion': service.get('platformVersion', ''),
                                    'taskDefinition': service['taskDefinition'],
                                    'deploymentConfiguration': service.get('deploymentConfiguration', {}),
                                    'networkConfiguration': service.get('networkConfiguration', {}),
                                    'loadBalancers': service.get('loadBalancers', []),
                                    'serviceRegistries': service.get('serviceRegistries', []),
                                    'createdAt': service.get('createdAt', ''),
                                    'createdBy': service.get('createdBy', ''),
                                    'enableExecuteCommand': service.get('enableExecuteCommand', False),
                                    'enableLogging': service.get('enableLogging', False),
                                    'tags': service.get('tags', [])
                                })
                        except Exception as e:
                            logger.warning(f"Failed to get service details for {service_arn}: {e}")
                            continue
                except Exception as e:
                    logger.warning(f"Failed to list services for cluster {cluster_arn}: {e}")
                    continue
            
            return services
        except Exception as e:
            logger.error(f"Failed to collect services: {e}")
            return []
    
    def _collect_tasks(self) -> List[Dict[str, Any]]:
        """Collect ECS tasks"""
        try:
            # List all clusters first
            clusters_response = self.ecs.list_clusters()
            tasks = []
            
            for cluster_arn in clusters_response.get('clusterArns', []):
                try:
                    # List tasks in each cluster
                    tasks_response = self.ecs.list_tasks(cluster=cluster_arn)
                    
                    for task_arn in tasks_response.get('taskArns', []):
                        try:
                            # Get detailed task info
                            task_detail = self.ecs.describe_tasks(
                                cluster=cluster_arn,
                                tasks=[task_arn]
                            )
                            
                            for task in task_detail.get('tasks', []):
                                tasks.append({
                                    'taskArn': task['taskArn'],
                                    'clusterArn': task['clusterArn'],
                                    'taskDefinitionArn': task['taskDefinitionArn'],
                                    'lastStatus': task['lastStatus'],
                                    'desiredStatus': task['desiredStatus'],
                                    'launchType': task['launchType'],
                                    'platformVersion': task.get('platformVersion', ''),
                                    'networkConfiguration': task.get('networkConfiguration', {}),
                                    'containers': task.get('containers', []),
                                    'createdAt': task.get('createdAt', ''),
                                    'startedAt': task.get('startedAt', ''),
                                    'stoppedAt': task.get('stoppedAt', ''),
                                    'stoppedReason': task.get('stoppedReason', ''),
                                    'stoppingAt': task.get('stoppingAt', ''),
                                    'tags': task.get('tags', [])
                                })
                        except Exception as e:
                            logger.warning(f"Failed to get task details for {task_arn}: {e}")
                            continue
                except Exception as e:
                    logger.warning(f"Failed to list tasks for cluster {cluster_arn}: {e}")
                    continue
            
            return tasks
        except Exception as e:
            logger.error(f"Failed to collect tasks: {e}")
            return []
    
    def _collect_clusters(self) -> List[Dict[str, Any]]:
        """Collect ECS clusters"""
        try:
            response = self.ecs.list_clusters()
            clusters = []
            
            for cluster_arn in response.get('clusterArns', []):
                try:
                    # Get detailed cluster info
                    cluster_detail = self.ecs.describe_clusters(clusters=[cluster_arn])
                    
                    for cluster in cluster_detail.get('clusters', []):
                        clusters.append({
                            'clusterArn': cluster['clusterArn'],
                            'clusterName': cluster['clusterName'],
                            'status': cluster['status'],
                            'runningTasksCount': cluster['runningTasksCount'],
                            'pendingTasksCount': cluster['pendingTasksCount'],
                            'activeServicesCount': cluster['activeServicesCount'],
                            'registeredContainerInstancesCount': cluster['registeredContainerInstancesCount'],
                            'capacityProviders': cluster.get('capacityProviders', []),
                            'defaultCapacityProviderStrategy': cluster.get('defaultCapacityProviderStrategy', []),
                            'tags': cluster.get('tags', [])
                        })
                except Exception as e:
                    logger.warning(f"Failed to get cluster details for {cluster_arn}: {e}")
                    continue
            
            return clusters
        except Exception as e:
            logger.error(f"Failed to collect clusters: {e}")
            return []


