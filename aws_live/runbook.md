# AWS Live Compliance - Operational Runbook

## Overview

This runbook provides operational procedures for managing the AWS Live Compliance system, including troubleshooting common issues, handling unknowns, and maintaining system health.

## System Architecture

```
EventBridge → SQS → SQS Consumer → Evaluator → Database
     ↓
CloudTrail Lake → Scheduled Queries → SQS
     ↓
Coverage Dashboard ← Health Dashboard ← Database
```

## Common Issues and Solutions

### 1. KMS Unknowns

**Symptoms:**
- Findings show status "UNKNOWN" for KMS-related controls
- Error messages contain "AccessDenied" or "kms:GetKeyRotationStatus"

**Root Cause:**
- Compliance role lacks KMS permissions
- KMS key policies restrict access

**Solution:**

1. **Update IAM Role Policy:**
```json
{
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Action": [
                "kms:DescribeKey",
                "kms:GetKeyRotationStatus",
                "kms:ListKeys",
                "kms:ListAliases"
            ],
            "Resource": "*"
        }
    ]
}
```

2. **Update KMS Key Policy Template:**
```json
{
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "AllowComplianceRole",
            "Effect": "Allow",
            "Principal": {
                "AWS": "arn:aws:iam::ACCOUNT:role/aws-live-compliance-role"
            },
            "Action": [
                "kms:DescribeKey",
                "kms:GetKeyRotationStatus"
            ],
            "Resource": "*"
        }
    ]
}
```

3. **Apply to All Customer-Managed Keys:**
```bash
# List all KMS keys
aws kms list-keys --query 'Keys[].KeyId' --output text

# Update each key policy
for key_id in $(aws kms list-keys --query 'Keys[].KeyId' --output text); do
    aws kms put-key-policy \
        --key-id $key_id \
        --policy-name default \
        --policy file://kms-policy.json
done
```

### 2. Throttling Issues

**Symptoms:**
- SQS queue depth increasing
- Error messages about rate limiting
- Slow event processing

**Solution:**

1. **Implement Exponential Backoff:**
```python
import time
import random

def exponential_backoff(attempt, base_delay=1, max_delay=60):
    delay = min(base_delay * (2 ** attempt) + random.uniform(0, 1), max_delay)
    time.sleep(delay)
```

2. **Configure SQS Visibility Timeout:**
```yaml
# CloudFormation
VisibilityTimeoutSeconds: 300  # 5 minutes
MessageRetentionPeriod: 1209600  # 14 days
```

3. **Set Up DLQ Alarms:**
```bash
aws cloudwatch put-metric-alarm \
    --alarm-name "aws-live-dlq-depth" \
    --alarm-description "Dead letter queue has messages" \
    --metric-name ApproximateNumberOfVisibleMessages \
    --namespace AWS/SQS \
    --statistic Average \
    --period 300 \
    --threshold 1 \
    --comparison-operator GreaterThanThreshold \
    --dimensions Name=QueueName,Value=aws-live-events-dlq
```

### 3. Event Processing Latency

**Symptoms:**
- Events taking > 60 seconds to process
- Queue depth not decreasing
- Stale findings

**Troubleshooting Steps:**

1. **Check Queue Depth:**
```bash
aws sqs get-queue-attributes \
    --queue-url https://sqs.region.amazonaws.com/account/aws-live-events \
    --attribute-names ApproximateNumberOfVisibleMessages
```

2. **Monitor Consumer Logs:**
```bash
# Check SQS consumer logs
tail -f /var/log/aws-live/sqs-consumer.log

# Look for errors
grep "ERROR" /var/log/aws-live/sqs-consumer.log
```

3. **Scale Consumer Instances:**
```bash
# Increase EC2 instance count
aws autoscaling update-auto-scaling-group \
    --auto-scaling-group-name aws-live-consumers \
    --desired-capacity 3
```

### 4. Database Connection Issues

**Symptoms:**
- "Connection refused" errors
- Database timeout errors
- Findings not being stored

**Solution:**

1. **Check Database Status:**
```bash
# Test connection
psql $DATABASE_URL -c "SELECT 1;"

# Check active connections
psql $DATABASE_URL -c "SELECT count(*) FROM pg_stat_activity;"
```

2. **Optimize Database:**
```sql
-- Add indexes for performance
CREATE INDEX CONCURRENTLY idx_findings_control_id_status 
ON findings(control_id, status);

CREATE INDEX CONCURRENTLY idx_findings_evaluated_at 
ON findings(evaluated_at);

-- Analyze tables
ANALYZE findings;
ANALYZE resources;
```

3. **Connection Pooling:**
```python
# Use connection pooling
from psycopg2 import pool

connection_pool = psycopg2.pool.SimpleConnectionPool(
    1, 20,  # min and max connections
    database_url
)
```

## Health Monitoring

### Key Metrics to Monitor

1. **Queue Health:**
   - Queue depth < 100 messages
   - DLQ depth = 0
   - Processing rate > 10 messages/minute

2. **Event Processing:**
   - P50 latency < 60 seconds
   - P95 latency < 3 minutes
   - Error rate < 5%

3. **Database Health:**
   - Connection count < 80% of max
   - Query response time < 1 second
   - Disk usage < 80%

4. **Coverage:**
   - Unknown rate < 20%
   - Success rate > 80%
   - All EventBridge rules enabled

### Health Dashboard Commands

```bash
# View overall health
python ui/health_dashboard.py --database-url $DATABASE_URL

# View coverage
python ui/coverage_dashboard.py --database-url $DATABASE_URL

# Export data
python ui/health_dashboard.py --database-url $DATABASE_URL --export health.json
```

## Maintenance Procedures

### Daily Tasks

1. **Check System Health:**
```bash
# Run health check
python ui/health_dashboard.py --database-url $DATABASE_URL

# Check for unknowns
python ui/coverage_dashboard.py --database-url $DATABASE_URL | grep "UNKNOWNS"
```

2. **Review DLQ:**
```bash
# Check DLQ messages
aws sqs receive-message \
    --queue-url https://sqs.region.amazonaws.com/account/aws-live-events-dlq \
    --max-number-of-messages 10
```

3. **Monitor Alarms:**
```bash
# Check CloudWatch alarms
aws cloudwatch describe-alarms \
    --alarm-names aws-live-queue-depth aws-live-dlq-depth
```

### Weekly Tasks

1. **Clean Up Old Data:**
```sql
-- Clean up old findings (older than 90 days)
DELETE FROM findings 
WHERE evaluated_at < NOW() - INTERVAL '90 days';

-- Clean up old evidence
-- (Implement S3 lifecycle policy)
```

2. **Update CloudTrail Lake Queries:**
```bash
# Refresh saved queries
python cloudtrail_lake/queries.py --action create

# Clean up old queries
python cloudtrail_lake/queries.py --action cleanup
```

3. **Review Unknowns:**
```bash
# Export unknowns for analysis
python ui/coverage_dashboard.py \
    --database-url $DATABASE_URL \
    --export unknowns.json
```

### Monthly Tasks

1. **Performance Review:**
   - Analyze query performance
   - Review error patterns
   - Update thresholds

2. **Security Review:**
   - Audit IAM permissions
   - Review KMS key policies
   - Check S3 bucket access

3. **Capacity Planning:**
   - Review queue metrics
   - Plan for scaling
   - Update resource limits

## Emergency Procedures

### System Down

1. **Immediate Response:**
```bash
# Check SQS consumer status
systemctl status aws-live-sqs-consumer

# Restart if needed
systemctl restart aws-live-sqs-consumer

# Check database connectivity
psql $DATABASE_URL -c "SELECT 1;"
```

2. **Scale Up:**
```bash
# Increase consumer instances
aws autoscaling update-auto-scaling-group \
    --auto-scaling-group-name aws-live-consumers \
    --desired-capacity 5
```

3. **Manual Processing:**
```bash
# Process DLQ messages manually
python events/sqs_consumer.py --config config.yaml --process-dlq
```

### Data Corruption

1. **Stop Processing:**
```bash
# Disable EventBridge rules
aws events disable-rule --name aws-live-config-events
aws events disable-rule --name aws-live-securityhub-events
```

2. **Restore from Backup:**
```bash
# Restore database
pg_restore --clean --if-exists -d $DATABASE_URL backup.sql

# Restore evidence
aws s3 sync s3://backup-bucket/evidence/ s3://$EVIDENCE_BUCKET/evidence/
```

3. **Resume Processing:**
```bash
# Re-enable rules
aws events enable-rule --name aws-live-config-events
aws events enable-rule --name aws-live-securityhub-events
```

## Troubleshooting Commands

### Database Issues

```bash
# Check database size
psql $DATABASE_URL -c "SELECT pg_size_pretty(pg_database_size(current_database()));"

# Check slow queries
psql $DATABASE_URL -c "SELECT query, mean_time, calls FROM pg_stat_statements ORDER BY mean_time DESC LIMIT 10;"

# Check locks
psql $DATABASE_URL -c "SELECT * FROM pg_locks WHERE NOT granted;"
```

### SQS Issues

```bash
# Purge queue (emergency only)
aws sqs purge-queue --queue-url https://sqs.region.amazonaws.com/account/aws-live-events

# Check queue attributes
aws sqs get-queue-attributes \
    --queue-url https://sqs.region.amazonaws.com/account/aws-live-events \
    --attribute-names All
```

### EventBridge Issues

```bash
# List rules
aws events list-rules --name-prefix aws-live

# Check rule targets
aws events list-targets-by-rule --rule aws-live-config-events

# Test rule
aws events test-event-pattern \
    --event-pattern '{"source":["aws.config"]}' \
    --event '{"source":"aws.config","detail-type":"Config Rules Compliance Change"}'
```

## Contact Information

- **On-Call Engineer:** [Contact Info]
- **Escalation:** [Manager Contact]
- **AWS Support:** [Support Case URL]

## Appendix

### Useful Scripts

```bash
#!/bin/bash
# Quick health check
python ui/health_dashboard.py --database-url $DATABASE_URL
python ui/coverage_dashboard.py --database-url $DATABASE_URL

# Process DLQ
python events/sqs_consumer.py --config config.yaml --process-dlq

# Export data
python ui/coverage_dashboard.py --database-url $DATABASE_URL --export backup-$(date +%Y%m%d).json
```

### Common Error Messages

| Error | Cause | Solution |
|-------|-------|----------|
| `AccessDenied: kms:GetKeyRotationStatus` | Missing KMS permissions | Update IAM role policy |
| `Connection refused` | Database down | Check database status |
| `Queue depth too high` | Consumer overloaded | Scale up consumers |
| `Event not found` | Invalid event format | Check EventBridge rules |
| `Unknown control` | Registry issue | Reload registry |

### Performance Tuning

```yaml
# SQS Consumer Configuration
max_messages: 10
wait_time_seconds: 20
visibility_timeout: 300

# Database Configuration
max_connections: 20
connection_timeout: 30
query_timeout: 60

# CloudTrail Lake
query_timeout: 300
max_results: 100
```

