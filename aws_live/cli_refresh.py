#!/usr/bin/env python3
"""
AWS Live Compliance Refresh CLI
- Refresh stale data without full baseline
- Run CloudTrail Lake queries
- Trigger service-specific signals
"""
import argparse
import boto3
import logging
import os
import sys
from datetime import datetime, timedelta, timezone
from typing import List, Dict, Any, Optional

# Add the aws_live directory to the path
sys.path.append(os.path.dirname(os.path.abspath(__file__)))

from collectors.iam import IAMCollector
from collectors.s3 import S3Collector
from collectors.ec2 import EC2Collector
from collectors.rds import RDSCollector
from collectors.kms import KMSCollector
from collectors.acm import ACMCollector
from collectors.logs import CloudWatchLogsCollector
from collectors.backup import BackupCollector
from events.lake_scheduler import LakeScheduler
from events.service_signals import ServiceSignalCollector
from events.stale_sweep import StaleSweep
from storage.state import StateStorage
from storage.evidence import EvidenceStorage
from registry.load import controls_for_resource

logger = logging.getLogger(__name__)

class RefreshCLI:
    def __init__(self, database_url: str, evidence_bucket: str, sqs_url: str, 
                 lake_workgroup: str, region: str, profile: Optional[str] = None):
        self.session = boto3.Session(region_name=region, profile_name=profile)
        self.state_storage = StateStorage(database_url)
        self.evidence_storage = EvidenceStorage(self.session, evidence_bucket)
        self.lake_scheduler = LakeScheduler(self.session, sqs_url, lake_workgroup)
        self.service_signal_collector = ServiceSignalCollector(self.session, sqs_url)
        self.stale_sweep = StaleSweep(self.session, database_url, sqs_url)
        self.region = region
        self.account_id = self.session.client('sts').get_caller_identity()['Account']

        # Initialize collectors
        self.collectors = {
            'iam': IAMCollector(self.session),
            's3': S3Collector(self.session),
            'ec2': EC2Collector(self.session),
            'rds': RDSCollector(self.session),
            'kms': KMSCollector(self.session),
            'acm': ACMCollector(self.session),
            'logs': CloudWatchLogsCollector(self.session),
            'backup': BackupCollector(self.session),
        }

    def run_catchup_scan(self, services: List[str], regions: List[str] = None):
        """Run a one-time catch-up scan for specified services and regions"""
        if regions is None:
            regions = [self.region]
        
        logger.info(f"Starting catch-up scan for services: {services} in regions: {regions}")
        
        for region in regions:
            logger.info(f"Processing region: {region}")
            
            # Update session region
            self.session = boto3.Session(region_name=region, profile_name=self.session.profile_name)
            
            for service_name in services:
                collector = self.collectors.get(service_name)
                if not collector:
                    logger.warning(f"No collector found for service: {service_name}. Skipping.")
                    continue
                
                try:
                    logger.info(f"Collecting data for {service_name} in {region}...")
                    collected_data = collector.collect_all()
                    
                    for resource_type, resources in collected_data.items():
                        if isinstance(resources, list):
                            for resource in resources:
                                resource_arn = resource.get('Arn') or resource.get('arn') or f"arn:aws:{resource_type.replace('.', ':')}:{region}:{self.account_id}:{resource.get('id', 'unknown')}"
                                
                                # Store resource
                                self.state_storage.upsert_resource(
                                    resource_arn, resource_type, region, self.account_id, 
                                    resource, resource.get('Tags', {})
                                )
                                
                                # Store evidence with proper metadata
                                evidence_result = self.evidence_storage.put_evidence_and_link(
                                    control_id="catchup",
                                    resource_type=resource_type,
                                    evidence={resource_type: resource},
                                    account_id=self.account_id,
                                    region=region,
                                    api_name=service_name,
                                    request_id=f"catchup-{datetime.now(timezone.utc).strftime('%Y%m%d%H%M%S')}",
                                    resource_arn=resource_arn
                                )
                                
                                if evidence_result.get('verified'):
                                    logger.debug(f"Stored evidence for {resource_arn}")
                                else:
                                    logger.error(f"Failed to store evidence for {resource_arn}: {evidence_result.get('error')}")
                        else:
                            # Handle account-level data
                            resource_arn = f"arn:aws:{resource_type.replace('.', ':')}:{region}:{self.account_id}:account"
                            self.state_storage.upsert_resource(
                                resource_arn, resource_type, region, self.account_id, resources, {}
                            )
                            
                            # Store evidence
                            evidence_result = self.evidence_storage.put_evidence_and_link(
                                control_id="catchup",
                                resource_type=resource_type,
                                evidence={resource_type: resources},
                                account_id=self.account_id,
                                region=region,
                                api_name=service_name,
                                request_id=f"catchup-{datetime.now(timezone.utc).strftime('%Y%m%d%H%M%S')}"
                            )
                            
                            if evidence_result.get('verified'):
                                logger.debug(f"Stored evidence for {resource_arn}")
                            else:
                                logger.error(f"Failed to store evidence for {resource_arn}: {evidence_result.get('error')}")
                    
                    logger.info(f"Successfully completed catch-up scan for {service_name} in {region}")
                    
                except Exception as e:
                    logger.error(f"Failed catch-up scan for {service_name} in {region}: {e}")
        
        logger.info("Catch-up scan completed.")

    def run_lake_queries(self, queries: List[str], regions: List[str] = None):
        """Run CloudTrail Lake queries for specified controls"""
        if regions is None:
            regions = [self.region]
        
        logger.info(f"Running CloudTrail Lake queries: {queries} in regions: {regions}")
        
        for region in regions:
            logger.info(f"Processing region: {region}")
            
            # Update session region
            self.session = boto3.Session(region_name=region, profile_name=self.session.profile_name)
            self.lake_scheduler = LakeScheduler(self.session, self.lake_scheduler.sqs_url, self.lake_scheduler.lake_workgroup)
            
            try:
                # Run all queries
                self.lake_scheduler.run_all_queries()
                logger.info(f"Successfully completed Lake queries in {region}")
                
            except Exception as e:
                logger.error(f"Failed Lake queries in {region}: {e}")
        
        logger.info("CloudTrail Lake queries completed.")

    def trigger_signals(self, lake_queries: bool, service_signals: bool):
        """Trigger CloudTrail Lake queries and service-specific signals"""
        logger.info("Triggering signals...")
        
        if lake_queries:
            self.lake_scheduler.run_all_queries()
            logger.info("CloudTrail Lake queries triggered.")
        
        if service_signals:
            self.service_signal_collector.run_all_collectors()
            logger.info("Service-specific signals triggered.")
        
        logger.info("Signal triggering completed.")

    def run_stale_sweep(self, stale_minutes: int):
        """Run the stale findings sweep job"""
        logger.info(f"Running stale findings sweep (threshold: {stale_minutes} minutes)...")
        
        self.stale_sweep.stale_threshold = timedelta(minutes=stale_minutes)
        self.stale_sweep.run_sweep()
        
        logger.info("Stale findings sweep completed.")

    def check_service_health(self, regions: List[str] = None):
        """Check service health and last event age"""
        if regions is None:
            regions = [self.region]
        
        logger.info(f"Checking service health in regions: {regions}")
        
        for region in regions:
            logger.info(f"Checking region: {region}")
            
            # Update session region
            self.session = boto3.Session(region_name=region, profile_name=self.session.profile_name)
            
            try:
                # Check Config
                config_client = self.session.client('configservice')
                recorders = config_client.describe_configuration_recorders()
                logger.info(f"Config recorders in {region}: {len(recorders.get('ConfigurationRecorders', []))}")
                
                # Check Security Hub
                try:
                    securityhub_client = self.session.client('securityhub')
                    hub = securityhub_client.describe_hub()
                    logger.info(f"Security Hub in {region}: {hub.get('HubArn', 'Not found')}")
                except Exception as e:
                    logger.warning(f"Security Hub not available in {region}: {e}")
                
                # Check GuardDuty
                try:
                    guardduty_client = self.session.client('guardduty')
                    detectors = guardduty_client.list_detectors()
                    logger.info(f"GuardDuty detectors in {region}: {len(detectors.get('DetectorIds', []))}")
                except Exception as e:
                    logger.warning(f"GuardDuty not available in {region}: {e}")
                
                # Check CloudTrail Lake
                try:
                    cloudtrail_client = self.session.client('cloudtrail')
                    data_stores = cloudtrail_client.list_event_data_stores()
                    logger.info(f"CloudTrail Lake data stores in {region}: {len(data_stores.get('EventDataStores', []))}")
                except Exception as e:
                    logger.warning(f"CloudTrail Lake not available in {region}: {e}")
                
            except Exception as e:
                logger.error(f"Failed to check service health in {region}: {e}")
        
        logger.info("Service health check completed.")

def main():
    parser = argparse.ArgumentParser(description="AWS Live Compliance Refresh CLI")
    parser.add_argument('--database-url', required=True, help='PostgreSQL database connection string.')
    parser.add_argument('--evidence-bucket', required=True, help='S3 bucket for evidence storage.')
    parser.add_argument('--sqs-url', required=True, help='SQS queue URL for events.')
    parser.add_argument('--lake-workgroup', default='CloudTrailLakeDefault', help='CloudTrail Lake workgroup name.')
    parser.add_argument('--region', default=os.getenv('AWS_REGION', 'us-east-1'), help='AWS region.')
    parser.add_argument('--profile', help='AWS profile to use.')
    parser.add_argument('--verbose', '-v', action='store_true', help='Enable verbose logging.')

    subparsers = parser.add_subparsers(dest='command', required=True)

    # Catch-up scan command
    catchup_parser = subparsers.add_parser('catchup', help='Run a one-time catch-up scan for specified services.')
    catchup_parser.add_argument('--services', nargs='+', required=True, 
                               choices=['iam', 's3', 'kms', 'ec2', 'rds', 'acm', 'logs', 'backup'],
                               help='List of services to scan.')
    catchup_parser.add_argument('--regions', nargs='+', help='List of regions to scan (default: current region).')

    # Lake queries command
    lake_parser = subparsers.add_parser('run-lake-queries', help='Run CloudTrail Lake queries for specified controls.')
    lake_parser.add_argument('--queries', nargs='+', 
                            choices=['ac_2_2', 'ac_6_10', 'ac_2_9'],
                            help='List of query types to run.')
    lake_parser.add_argument('--regions', nargs='+', help='List of regions to run queries in (default: current region).')

    # Trigger signals command
    signals_parser = subparsers.add_parser('signals', help='Trigger CloudTrail Lake queries and service-specific signals.')
    signals_parser.add_argument('--lake-queries', action='store_true', help='Trigger CloudTrail Lake queries.')
    signals_parser.add_argument('--service-signals', action='store_true', help='Trigger service-specific signal collectors.')

    # Stale sweep command
    stale_parser = subparsers.add_parser('stale', help='Run the stale findings sweep job.')
    stale_parser.add_argument('--stale-minutes', type=int, default=1440, 
                             help='Threshold in minutes for a finding to be considered stale (default: 1440 minutes = 24 hours).')

    # Health check command
    health_parser = subparsers.add_parser('health', help='Check service health and last event age.')
    health_parser.add_argument('--regions', nargs='+', help='List of regions to check (default: current region).')

    args = parser.parse_args()

    # Configure logging
    log_level = logging.DEBUG if args.verbose else logging.INFO
    logging.basicConfig(
        level=log_level,
        format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
    )

    # Initialize CLI
    cli = RefreshCLI(
        database_url=args.database_url,
        evidence_bucket=args.evidence_bucket,
        sqs_url=args.sqs_url,
        lake_workgroup=args.lake_workgroup,
        region=args.region,
        profile=args.profile
    )

    # Execute command
    if args.command == 'catchup':
        cli.run_catchup_scan(args.services, args.regions)
    elif args.command == 'run-lake-queries':
        cli.run_lake_queries(args.queries, args.regions)
    elif args.command == 'signals':
        cli.trigger_signals(args.lake_queries, args.service_signals)
    elif args.command == 'stale':
        cli.run_stale_sweep(args.stale_minutes)
    elif args.command == 'health':
        cli.check_service_health(args.regions)

if __name__ == '__main__':
    main()