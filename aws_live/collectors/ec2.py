"""
EC2 Collector - Gathers EC2-related evidence for compliance checks
"""
import boto3
import json
from datetime import datetime
from typing import Dict, Any, Optional, List
import logging

logger = logging.getLogger(__name__)

class EC2Collector:
    def __init__(self, session: boto3.Session):
        self.ec2 = session.client('ec2')
        self.config = session.client('config')
        
    def collect_instances(self) -> Dict[str, Any]:
        """Collect EC2 instances with security group and subnet information"""
        try:
            instances = []
            response = self.ec2.describe_instances()
            
            for reservation in response.get('Reservations', []):
                for instance in reservation.get('Instances', []):
                    instance_data = {
                        "InstanceId": instance['InstanceId'],
                        "InstanceType": instance['InstanceType'],
                        "State": instance['State']['Name'],
                        "LaunchTime": instance['LaunchTime'].isoformat(),
                        "ImageId": instance['ImageId'],
                        "VpcId": instance.get('VpcId'),
                        "SubnetId": instance.get('SubnetId'),
                        "SecurityGroups": instance.get('SecurityGroups', []),
                        "IamInstanceProfile": instance.get('IamInstanceProfile', {}),
                        "Tags": instance.get('Tags', [])
                    }
                    
                    # Get subnet information
                    if instance.get('SubnetId'):
                        try:
                            subnet_response = self.ec2.describe_subnets(SubnetIds=[instance['SubnetId']])
                            if subnet_response['Subnets']:
                                subnet = subnet_response['Subnets'][0]
                                instance_data["Subnet"] = {
                                    "SubnetId": subnet['SubnetId'],
                                    "VpcId": subnet['VpcId'],
                                    "CidrBlock": subnet['CidrBlock'],
                                    "AvailabilityZone": subnet['AvailabilityZone'],
                                    "MapPublicIpOnLaunch": subnet.get('MapPublicIpOnLaunch', False),
                                    "Public": subnet.get('MapPublicIpOnLaunch', False)
                                }
                        except Exception as e:
                            logger.warning(f"Failed to get subnet info for {instance['SubnetId']}: {e}")
                            instance_data["Subnet"] = {"Public": False}
                    
                    instances.append(instance_data)
            
            return {
                "instances": instances,
                "timestamp": datetime.utcnow().isoformat(),
                "region": self.ec2.meta.region_name
            }
        except Exception as e:
            logger.error(f"Failed to collect EC2 instances: {e}")
            return {"error": str(e), "timestamp": datetime.utcnow().isoformat()}
    
    def collect_volumes(self) -> Dict[str, Any]:
        """Collect EBS volumes with encryption information"""
        try:
            volumes = []
            response = self.ec2.describe_volumes()
            
            for volume in response.get('Volumes', []):
                volume_data = {
                    "VolumeId": volume['VolumeId'],
                    "Size": volume['Size'],
                    "VolumeType": volume['VolumeType'],
                    "State": volume['State'],
                    "Encrypted": volume['Encrypted'],
                    "KmsKeyId": volume.get('KmsKeyId'),
                    "CreateTime": volume['CreateTime'].isoformat(),
                    "Attachments": volume.get('Attachments', []),
                    "Tags": volume.get('Tags', [])
                }
                volumes.append(volume_data)
            
            return {
                "volumes": volumes,
                "timestamp": datetime.utcnow().isoformat(),
                "region": self.ec2.meta.region_name
            }
        except Exception as e:
            logger.error(f"Failed to collect EBS volumes: {e}")
            return {"error": str(e), "timestamp": datetime.utcnow().isoformat()}
    
    def collect_security_groups(self) -> Dict[str, Any]:
        """Collect security groups with rules"""
        try:
            security_groups = []
            response = self.ec2.describe_security_groups()
            
            for sg in response.get('SecurityGroups', []):
                sg_data = {
                    "GroupId": sg['GroupId'],
                    "GroupName": sg['GroupName'],
                    "Description": sg['Description'],
                    "VpcId": sg['VpcId'],
                    "IpPermissions": sg.get('IpPermissions', []),
                    "IpPermissionsEgress": sg.get('IpPermissionsEgress', []),
                    "Tags": sg.get('Tags', [])
                }
                security_groups.append(sg_data)
            
            return {
                "security_groups": security_groups,
                "timestamp": datetime.utcnow().isoformat(),
                "region": self.ec2.meta.region_name
            }
        except Exception as e:
            logger.error(f"Failed to collect security groups: {e}")
            return {"error": str(e), "timestamp": datetime.utcnow().isoformat()}
    
    def collect_vpcs(self) -> Dict[str, Any]:
        """Collect VPCs with flow logs information"""
        try:
            vpcs = []
            response = self.ec2.describe_vpcs()
            
            for vpc in response.get('Vpcs', []):
                vpc_data = {
                    "VpcId": vpc['VpcId'],
                    "CidrBlock": vpc['CidrBlock'],
                    "State": vpc['State'],
                    "IsDefault": vpc.get('IsDefault', False),
                    "Tags": vpc.get('Tags', [])
                }
                
                # Check for flow logs
                try:
                    flow_logs_response = self.ec2.describe_flow_logs(
                        Filters=[{'Name': 'resource-id', 'Values': [vpc['VpcId']]}]
                    )
                    vpc_data["FlowLogsEnabled"] = len(flow_logs_response.get('FlowLogs', [])) > 0
                    vpc_data["FlowLogs"] = flow_logs_response.get('FlowLogs', [])
                except Exception as e:
                    logger.warning(f"Failed to get flow logs for VPC {vpc['VpcId']}: {e}")
                    vpc_data["FlowLogsEnabled"] = False
                    vpc_data["FlowLogs"] = []
                
                vpcs.append(vpc_data)
            
            return {
                "vpcs": vpcs,
                "timestamp": datetime.utcnow().isoformat(),
                "region": self.ec2.meta.region_name
            }
        except Exception as e:
            logger.error(f"Failed to collect VPCs: {e}")
            return {"error": str(e), "timestamp": datetime.utcnow().isoformat()}
    
    def collect_snapshots(self) -> Dict[str, Any]:
        """Collect EBS snapshots with encryption information"""
        try:
            snapshots = []
            response = self.ec2.describe_snapshots(OwnerIds=['self'])
            
            for snapshot in response.get('Snapshots', []):
                snapshot_data = {
                    "SnapshotId": snapshot['SnapshotId'],
                    "VolumeId": snapshot['VolumeId'],
                    "State": snapshot['State'],
                    "StartTime": snapshot['StartTime'].isoformat(),
                    "Progress": snapshot['Progress'],
                    "OwnerId": snapshot['OwnerId'],
                    "Description": snapshot.get('Description', ''),
                    "Encrypted": snapshot['Encrypted'],
                    "KmsKeyId": snapshot.get('KmsKeyId'),
                    "Tags": snapshot.get('Tags', [])
                }
                snapshots.append(snapshot_data)
            
            return {
                "snapshots": snapshots,
                "timestamp": datetime.utcnow().isoformat(),
                "region": self.ec2.meta.region_name
            }
        except Exception as e:
            logger.error(f"Failed to collect EBS snapshots: {e}")
            return {"error": str(e), "timestamp": datetime.utcnow().isoformat()}
    
    def collect_all(self) -> Dict[str, Any]:
        """Collect all EC2 evidence"""
        return {
            "ec2": {
                **self.collect_instances(),
                **self.collect_volumes(),
                **self.collect_security_groups(),
                **self.collect_vpcs(),
                **self.collect_snapshots()
            }
        }

