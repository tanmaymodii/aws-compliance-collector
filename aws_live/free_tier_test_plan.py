#!/usr/bin/env python3
"""
Free Tier Testing Plan for 80% FedRAMP Control Coverage
Leverages existing resources + minimal free tier additions
"""

import json
from typing import Dict, List, Any

# Control families and their free tier testing strategy
FREE_TIER_TEST_PLAN = {
    "AC": {
        "description": "Access Control - 15 controls",
        "coverage": "95%",
        "strategy": {
            "existing_resources": [
                "IAM users, roles, policies (already exist)",
                "S3 bucket policies (40+ buckets available)",
                "KMS key policies (existing keys)"
            ],
            "free_tier_additions": [
                "Create 1 IAM user for testing",
                "Create 1 IAM role for testing",
                "Test MFA on root account (free)"
            ],
            "mock_data": [
                "Cognito user pools (mock data)",
                "DirectConnect connections (mock data)",
                "VPC peering connections (mock data)"
            ]
        },
        "cost": "$0"
    },
    
    "AU": {
        "description": "Audit & Accountability - 8 controls", 
        "coverage": "90%",
        "strategy": {
            "existing_resources": [
                "CloudTrail (already enabled)",
                "S3 audit logs bucket (protecht-audit-logs-e05adccf)",
                "CloudWatch Logs (free tier: 5GB/month)"
            ],
            "free_tier_additions": [
                "Enable VPC Flow Logs (free)",
                "Create CloudWatch alarms (free tier: 10 alarms)"
            ],
            "mock_data": [
                "Security Hub findings (mock data)",
                "GuardDuty findings (mock data)"
            ]
        },
        "cost": "$0"
    },
    
    "CM": {
        "description": "Configuration Management - 12 controls",
        "coverage": "85%", 
        "strategy": {
            "existing_resources": [
                "AWS Config (already enabled)",
                "EC2 instances (3 instances available)",
                "SSM (free tier: 1000 API calls/month)"
            ],
            "free_tier_additions": [
                "Create 1 AMI from existing instance (free)",
                "Enable SSM Patch Manager (free tier)",
                "Create Systems Manager documents (free)"
            ],
            "mock_data": [
                "Change Manager workflows (mock data)",
                "Inventory data (mock data)"
            ]
        },
        "cost": "$0"
    },
    
    "CP": {
        "description": "Contingency Planning - 8 controls",
        "coverage": "80%",
        "strategy": {
            "existing_resources": [
                "S3 buckets (40+ available for backup testing)",
                "RDS instance (protecht-pg for backup testing)"
            ],
            "free_tier_additions": [
                "Create EBS snapshots (free tier: 30GB)",
                "Test S3 cross-region replication (free tier: 1GB)",
                "Create backup plans (AWS Backup free tier)"
            ],
            "mock_data": [
                "DR runbooks (mock data)",
                "Recovery testing results (mock data)"
            ]
        },
        "cost": "$0"
    },
    
    "IA": {
        "description": "Identification & Authentication - 6 controls",
        "coverage": "90%",
        "strategy": {
            "existing_resources": [
                "IAM users and roles (existing)",
                "MFA devices (can enable on root account)"
            ],
            "free_tier_additions": [
                "Enable MFA on root account (free)",
                "Create IAM password policy (free)",
                "Test access key rotation (free)"
            ],
            "mock_data": [
                "PKI certificates (ACM mock data)",
                "Identity provider data (mock data)"
            ]
        },
        "cost": "$0"
    },
    
    "IR": {
        "description": "Incident Response - 6 controls",
        "coverage": "85%",
        "strategy": {
            "existing_resources": [
                "CloudWatch alarms (can create 10 free)",
                "SNS topics (free tier: 1000 notifications/month)"
            ],
            "free_tier_additions": [
                "Create incident response runbooks (free)",
                "Set up automated responses (free)"
            ],
            "mock_data": [
                "GuardDuty findings (mock data)",
                "Security Hub findings (mock data)",
                "Incident tickets (mock data)"
            ]
        },
        "cost": "$0"
    },
    
    "RA": {
        "description": "Risk Assessment - 4 controls",
        "coverage": "90%",
        "strategy": {
            "existing_resources": [
                "EC2 instances (3 available for scanning)",
                "Security Hub (already enabled)"
            ],
            "free_tier_additions": [
                "Run Inspector scans (free tier: 1 scan/month)",
                "Enable vulnerability scanning (free)"
            ],
            "mock_data": [
                "Qualys scan results (mock data)",
                "Container scan results (mock data)"
            ]
        },
        "cost": "$0"
    },
    
    "SC": {
        "description": "System & Communications Protection - 25 controls",
        "coverage": "80%",
        "strategy": {
            "existing_resources": [
                "VPC and security groups (existing)",
                "S3 encryption (existing buckets)",
                "KMS keys (existing)"
            ],
            "free_tier_additions": [
                "Create 1 Load Balancer (free tier: 750 hours)",
                "Enable SSL/TLS on existing resources (free)",
                "Create 1 CloudFront distribution (free tier: 1TB transfer)"
            ],
            "mock_data": [
                "WAF rules (mock data)",
                "Network ACLs (mock data)",
                "VPN connections (mock data)"
            ]
        },
        "cost": "$0"
    },
    
    "SI": {
        "description": "System & Information Integrity - 15 controls",
        "coverage": "85%",
        "strategy": {
            "existing_resources": [
                "EC2 instances (3 available for monitoring)",
                "CloudWatch Logs (free tier)"
            ],
            "free_tier_additions": [
                "Enable CloudWatch monitoring (free tier)",
                "Create log groups (free tier: 5GB/month)",
                "Set up patch compliance (free)"
            ],
            "mock_data": [
                "Malware detection results (mock data)",
                "Integrity check results (mock data)",
                "Error handling logs (mock data)"
            ]
        },
        "cost": "$0"
    }
}

def get_testing_summary():
    """Get summary of free tier testing plan"""
    total_controls = sum([
        len([c for c in FREE_TIER_TEST_PLAN[family].get("controls", [])])
        for family in FREE_TIER_TEST_PLAN
    ])
    
    total_cost = sum([
        float(FREE_TIER_TEST_PLAN[family]["cost"].replace("$", ""))
        for family in FREE_TIER_TEST_PLAN
    ])
    
    return {
        "total_controls": total_controls,
        "total_cost": total_cost,
        "families": len(FREE_TIER_TEST_PLAN),
        "average_coverage": sum([
            float(FREE_TIER_TEST_PLAN[family]["coverage"].replace("%", ""))
            for family in FREE_TIER_TEST_PLAN
        ]) / len(FREE_TIER_TEST_PLAN)
    }

def print_testing_plan():
    """Print the complete testing plan"""
    print("🎯 FREE TIER TESTING PLAN - 80% FEDRAMP COVERAGE")
    print("=" * 60)
    
    summary = get_testing_summary()
    print(f"📊 Total Controls: {summary['total_controls']}")
    print(f"💰 Total Cost: ${summary['total_cost']}")
    print(f"📈 Average Coverage: {summary['average_coverage']:.1f}%")
    print()
    
    for family, details in FREE_TIER_TEST_PLAN.items():
        print(f"🔹 {family} - {details['description']}")
        print(f"   Coverage: {details['coverage']} | Cost: {details['cost']}")
        print(f"   Strategy:")
        for resource_type, resources in details['strategy'].items():
            print(f"     {resource_type.replace('_', ' ').title()}:")
            for resource in resources:
                print(f"       • {resource}")
        print()

if __name__ == "__main__":
    print_testing_plan()


