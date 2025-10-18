# AWS Live Compliance - Phase 2 (Event-Driven)

Phase 2 transforms the compliance system from batch processing to real-time event-driven architecture with selective re-checks and comprehensive monitoring.

## 🚀 What's New in Phase 2

### Event-Driven Architecture
- **EventBridge Integration**: Real-time events from AWS Config, Security Hub, CloudTrail
- **SQS Processing**: Scalable event queue with dead letter handling
- **Selective Re-evaluation**: Only impacted controls re-evaluate on changes
- **Sub-60s Latency**: P50 < 60s, P95 < 3m event processing

### Enhanced Evaluation Engine
- **Native Evaluator**: AWS Config, Security Hub, GuardDuty integration
- **Custom Evaluator**: CloudTrail Lake queries, direct boto3 calls
- **Mixed Evaluator**: Combines native + custom for comprehensive coverage
- **Tri-state Results**: PASS/FAIL/UNKNOWN with detailed reasoning

### CloudTrail Lake Integration
- **Saved Queries**: Pre-built queries for custom controls
- **Scheduled Execution**: Every 15 minutes via EventBridge
- **Custom Controls**: AC-2(2), AC-6(10), AC-2(9) with real-time monitoring

### Advanced Monitoring
- **Coverage Dashboard**: Native/Custom/Mixed counts with fix hints
- **Health Dashboard**: System health score, queue metrics, error rates
- **Operational Runbook**: Complete troubleshooting and maintenance guide

## 📁 Phase 2 Architecture

```
EventBridge Rules → SQS Queue → SQS Consumer → Evaluator v2 → Database
       ↓
CloudTrail Lake → Scheduled Queries → SQS → Evaluator v2
       ↓
Coverage Dashboard ← Health Dashboard ← Database
```

## 🛠️ New Components

### Event Processing
- `events/sqs_consumer.py` - Main event processor
- `evaluator/dispatcher.py` - Routes to Native/Custom evaluators
- `evaluator/native.py` - AWS service integration
- `evaluator/custom.py` - CloudTrail Lake + boto3

### CloudTrail Lake
- `cloudtrail_lake/queries.py` - Saved queries and scheduling
- Custom controls for privilege escalation, root usage, temp users

### Monitoring & UI
- `ui/coverage_dashboard.py` - Coverage analysis with fix hints
- `ui/health_dashboard.py` - System health monitoring
- `runbook.md` - Operational procedures

### Infrastructure
- `iac/eventbridge-sqs.yaml` - CloudFormation template
- `deploy.py` - Automated deployment script

## 🚀 Quick Start

### 1. Deploy Infrastructure

```bash
# Deploy EventBridge + SQS infrastructure
python deploy.py --config config.yaml --environment prod

# Or dry run first
python deploy.py --config config.yaml --environment prod --dry-run
```

### 2. Start Event Processing

```bash
# Start SQS consumer
python events/sqs_consumer.py --config config.yaml

# Or run in background
nohup python events/sqs_consumer.py --config config.yaml > sqs_consumer.log 2>&1 &
```

### 3. Setup CloudTrail Lake

```bash
# Create saved queries
python cloudtrail_lake/queries.py --action create

# Setup scheduled execution
python cloudtrail_lake/queries.py --action schedule
```

### 4. Monitor System

```bash
# View coverage dashboard
python ui/coverage_dashboard.py --database-url $DATABASE_URL

# View health dashboard
python ui/health_dashboard.py --database-url $DATABASE_URL

# Export data
python ui/coverage_dashboard.py --database-url $DATABASE_URL --export coverage.json
```

## 📊 New Dashboards

### Coverage Dashboard
Shows compliance coverage by automation path:

```
COVERAGE BY AUTOMATION PATH:
NATIVE:
  Controls: 15
  Findings: 150 (Pass: 120, Fail: 20, Unknown: 10)
  Pass Rate: 80.0%
  Unknown Rate: 6.7%

CUSTOM:
  Controls: 8
  Findings: 80 (Pass: 70, Fail: 5, Unknown: 5)
  Pass Rate: 87.5%
  Unknown Rate: 6.3%

MIXED:
  Controls: 11
  Findings: 110 (Pass: 95, Fail: 10, Unknown: 5)
  Pass Rate: 86.4%
  Unknown Rate: 4.5%
```

### Health Dashboard
Shows system health metrics:

```
OVERALL HEALTH: 🟢 85/100 (GOOD)

SQS QUEUE HEALTH:
Queue: aws-live-events
Messages: 5
Processing: 2
Delayed: 0

EVENT PROCESSING METRICS:
Queue Depth (avg): 3.2
Queue Depth (max): 15
DLQ Depth (avg): 0.0
DLQ Depth (max): 0

ERROR RATES (24h):
Error Rate: 2.5%
Unknown Rate: 8.3%
Total Findings: 340
```

## 🔧 Configuration

### Updated config.yaml

```yaml
# Phase 2 Configuration
region: us-east-1
profile: default
environment: prod

# Event Processing
sqs_queue_url: https://sqs.us-east-1.amazonaws.com/123456789012/aws-live-events
dlq_url: https://sqs.us-east-1.amazonaws.com/123456789012/aws-live-events-dlq

# CloudTrail Lake
cloudtrail_lake_queries:
  - temp_user_expired_count
  - privilege_escalation_attempts
  - root_usage_and_shared_creds

# Monitoring
monitoring:
  queue_depth_threshold: 100
  dlq_depth_threshold: 1
  health_check_interval: 300
```

## 🎯 Event Processing Flow

### 1. Event Sources
- **AWS Config**: Configuration changes, compliance updates
- **Security Hub**: New findings, standard updates
- **CloudTrail**: API calls, user activities
- **CloudTrail Lake**: Scheduled queries (15 min)

### 2. Event Processing
```python
# Event → Resource Type → Controls → Evaluation
event = {
    "source": "aws.config",
    "detail-type": "Configuration Item Change Notification",
    "detail": {
        "configurationItem": {
            "resourceType": "AWS::IAM::User",
            "resourceId": "test-user"
        }
    }
}

# Parse event
resource_type, arn, region, account_id = parse_event(event)

# Find impacted controls
controls = controls_for_resource(resource_type)

# Evaluate each control
for control in controls:
    result = evaluate_control(control, resource_data)
    store_finding(control.id, arn, result)
```

### 3. Evaluation Types

#### Native Evaluation
- Uses AWS Config rules
- Security Hub findings
- GuardDuty detectors
- Inspector assessments

#### Custom Evaluation
- CloudTrail Lake queries
- Direct boto3 API calls
- Custom business logic
- External data sources

#### Mixed Evaluation
- Combines native + custom
- Fallback mechanisms
- Comprehensive coverage

## 📈 Performance Metrics

### Acceptance Criteria (Phase 2)
- ✅ Event → finding update latency < 60s P50, < 3m P95
- ✅ No full baseline re-runs; only impacted controls
- ✅ UI shows coverage (Native/Custom/Mixed) with unknowns
- ✅ Unknowns include fix hints for remediation

### Monitoring Alarms
```bash
# Queue depth alarm
aws cloudwatch put-metric-alarm \
    --alarm-name "aws-live-queue-depth" \
    --threshold 100 \
    --comparison-operator GreaterThanThreshold

# DLQ depth alarm
aws cloudwatch put-metric-alarm \
    --alarm-name "aws-live-dlq-depth" \
    --threshold 1 \
    --comparison-operator GreaterThanThreshold
```

## 🔍 Troubleshooting

### Common Issues

1. **High Queue Depth**
   - Scale up SQS consumers
   - Check for processing errors
   - Review EventBridge rules

2. **Unknown Findings**
   - Check IAM permissions
   - Verify service access
   - Review fix hints in dashboard

3. **Event Processing Delays**
   - Monitor queue metrics
   - Check consumer logs
   - Verify database connectivity

### Debug Commands

```bash
# Check queue status
aws sqs get-queue-attributes \
    --queue-url $SQS_QUEUE_URL \
    --attribute-names All

# View consumer logs
tail -f /var/log/aws-live/sqs-consumer.log

# Test event processing
python events/sqs_consumer.py --config config.yaml --test-event
```

## 📚 Operational Runbook

See `runbook.md` for complete operational procedures:

- **Daily Tasks**: Health checks, DLQ monitoring
- **Weekly Tasks**: Data cleanup, query updates
- **Monthly Tasks**: Performance review, capacity planning
- **Emergency Procedures**: System down, data corruption
- **Troubleshooting**: Common issues and solutions

## 🚀 Deployment

### Automated Deployment

```bash
# Full Phase 2 deployment
python deploy.py --config config.yaml --environment prod

# Infrastructure only
python deploy.py --config config.yaml --environment prod --infrastructure-only

# CloudTrail Lake only
python deploy.py --config config.yaml --environment prod --cloudtrail-only
```

### Manual Deployment

```bash
# 1. Deploy CloudFormation
aws cloudformation create-stack \
    --stack-name aws-live-compliance-prod \
    --template-body file://iac/eventbridge-sqs.yaml

# 2. Setup CloudTrail Lake
python cloudtrail_lake/queries.py --action create

# 3. Start consumers
python events/sqs_consumer.py --config config.yaml
```

## 📊 Migration from Phase 1

### Backward Compatibility
- Phase 1 baseline runner still works
- Existing database schema unchanged
- Registry format extended (not breaking)

### Migration Steps
1. Deploy Phase 2 infrastructure
2. Start event processing
3. Run baseline to populate initial state
4. Monitor event-driven updates
5. Gradually reduce baseline frequency

## 🎉 Success Metrics

### Phase 2 "Done" Criteria
- ✅ Event → finding update latency < 60s P50, < 3m P95
- ✅ No full baseline re-runs; only impacted controls re-evaluate
- ✅ UI shows coverage (Native/Custom/Mixed) and unknowns with remediation hints
- ✅ Runbook covers KMS unknowns and throttling handling
- ✅ Health tiles show last event time, queue depth, error rate

### Key Performance Indicators
- **Latency**: P50 < 60s, P95 < 3m
- **Coverage**: Unknown rate < 20%
- **Health**: System health score > 80
- **Reliability**: Error rate < 5%

## 🔗 Related Documentation

- [Phase 1 README](README.md) - Baseline system
- [Runbook](runbook.md) - Operational procedures
- [API Reference](docs/api.md) - Developer documentation
- [Troubleshooting Guide](docs/troubleshooting.md) - Common issues

---

**Phase 2 Status**: ✅ Complete - Ready for Production Deployment

