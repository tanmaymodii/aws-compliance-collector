# AWS Live Compliance System

A comprehensive AWS compliance monitoring system that turns on sensors, loads control lists into a registry, and provides clean baseline assessments across core AWS services.

## Overview

This system implements Phase 1 of a FedRAMP compliance monitoring solution with the following goals:
- Turn on sensors across core AWS services
- Load control list into a registry from CSV
- Generate clean baseline (pass/fail/unknown) across core services
- Store evidence and findings for ongoing monitoring

## Architecture

```
aws_live/
├── collectors/          # AWS service collectors
│   ├── iam.py          # IAM users, policies, account settings
│   ├── s3.py           # S3 buckets, encryption, public access
│   ├── ec2.py          # EC2 instances, volumes, security groups
│   ├── rds.py          # RDS instances, snapshots
│   ├── kms.py          # KMS keys, rotation, policies
│   ├── cloudtrail.py   # CloudTrail trails, configuration
│   ├── securityhub.py  # SecurityHub findings, configuration
│   └── guardduty.py    # GuardDuty detectors, findings
├── registry/           # Control definitions
│   └── registry.yaml   # FedRAMP controls mapped to AWS resources
├── evaluator/          # Rules engine
│   └── rules.py        # JMESPath-like evaluation engine
├── storage/            # Data persistence
│   ├── evidence.py     # S3 evidence blob storage
│   └── state.py        # Postgres state management
├── tests/              # Test suite
│   ├── test_rules_engine.py
│   └── test_permissions.py
├── cli.py              # Main CLI interface
├── dashboard.py        # Compliance dashboard
├── config.yaml         # Configuration file
└── requirements.txt    # Python dependencies
```

## Features

### Core Collectors
- **IAM**: Users, policies, password policy, MFA, access keys
- **S3**: Buckets, encryption, public access, versioning
- **EC2**: Instances, volumes, security groups, VPCs, snapshots
- **RDS**: Instances, snapshots, encryption, backups
- **KMS**: Keys, rotation, policies
- **CloudTrail**: Trails, configuration, event selectors
- **SecurityHub**: Hubs, findings, standards
- **GuardDuty**: Detectors, findings, configuration

### Registry Format
Each control in `registry.yaml` includes:
- `id`: Unique control identifier
- `title`: Human-readable control name
- `type`: Technical/Administrative
- `resource_types`: AWS resource types to evaluate
- `automation_path`: Native/Custom
- `pass_if`: JMESPath-like evaluation expression
- `live_sources`: Data sources to use
- `evidence_fields`: JSONPath expressions for evidence

### Rules Engine
- JMESPath-like expression evaluation
- Support for functions: `length()`, `days_ago()`, `contains()`, etc.
- Logical operators: `&&`, `||`, `==`, `!=`, `>=`, `<=`
- Array and object property access
- Error handling for missing permissions

### Storage
- **Evidence**: Compressed JSON blobs in S3
- **State**: Postgres database for resources and findings
- **Findings**: Pass/Fail/Unknown status with evidence

## Installation

1. **Clone and setup**:
   ```bash
   cd aws_live
   pip install -r requirements.txt
   ```

2. **Configure AWS credentials**:
   ```bash
   aws configure
   # or set environment variables
   export AWS_ACCESS_KEY_ID=your_key
   export AWS_SECRET_ACCESS_KEY=your_secret
   export AWS_DEFAULT_REGION=us-east-1
   ```

3. **Setup PostgreSQL database**:
   ```bash
   createdb compliance
   # Update config.yaml with your database URL
   ```

4. **Create S3 bucket for evidence**:
   ```bash
   aws s3 mb s3://your-compliance-evidence-bucket
   # Update config.yaml with your bucket name
   ```

## Configuration

Edit `config.yaml`:

```yaml
region: us-east-1
profile: default
evidence_bucket: your-compliance-evidence-bucket
database_url: postgresql://user:password@localhost:5432/compliance
registry_path: registry/registry.yaml
```

## Usage

### Run Baseline Assessment

```bash
python cli.py --config config.yaml
```

### View Dashboard

```bash
# Overall summary
python dashboard.py --database-url postgresql://user:password@localhost:5432/compliance

# Failed controls only
python dashboard.py --database-url postgresql://user:password@localhost:5432/compliance --failed-only

# Specific control details
python dashboard.py --database-url postgresql://user:password@localhost:5432/compliance --control "IA-2(6)-Root-MFA"

# Export to JSON
python dashboard.py --database-url postgresql://user:password@localhost:5432/compliance --export results.json
```

### Run Tests

```bash
python -m pytest tests/
```

## Control Examples

### IAM Password Policy
```yaml
- id: "IA-5-Password-Policy"
  title: "Authenticator Management (Password Policy)"
  type: "Technical"
  resource_types: ["aws.iam.account"]
  pass_if: 'iam["password_policy"].MinimumPasswordLength >= 14 && iam["password_policy"].RequireUppercaseCharacters == true'
  live_sources: ["iam"]
  evidence_fields:
    - "$.iam.password_policy"
```

### S3 Encryption
```yaml
- id: "SC-28(1)-S3-Encryption"
  title: "Protection of Information at Rest (S3)"
  type: "Technical"
  resource_types: ["aws.s3.bucket"]
  pass_if: 's3["buckets"][].DefaultEncryption.Enabled == true'
  live_sources: ["s3"]
  evidence_fields:
    - "$.s3.buckets"
```

## Error Handling

The system gracefully handles:
- **Access Denied**: Returns UNKNOWN status with error message
- **Missing Resources**: Logs warning, continues evaluation
- **Network Issues**: Retries with exponential backoff
- **Invalid Expressions**: Returns UNKNOWN with syntax error

## Monitoring

### Success Metrics
- >95% successful evidence collection
- All controls evaluated (no crashes)
- Evidence stored in S3
- Findings persisted to database

### Dashboard Metrics
- Total resources discovered
- Pass/Fail/Unknown counts by control
- Failed controls requiring attention
- Evidence collection success rate

## Development

### Adding New Collectors

1. Create collector in `collectors/`
2. Implement `collect_all()` method
3. Add to `cli.py` collectors dict
4. Update registry with new resource types

### Adding New Controls

1. Add control to `registry.yaml`
2. Define `pass_if` expression
3. Specify `resource_types` and `live_sources`
4. Test with sample data

### Custom Functions

Add functions to `RulesEngine` class:
```python
def _custom_function(self, *args):
    # Implementation
    return result
```

## Troubleshooting

### Common Issues

1. **Permission Denied**: Ensure AWS credentials have required permissions
2. **Database Connection**: Check PostgreSQL is running and accessible
3. **S3 Access**: Verify bucket exists and is accessible
4. **Expression Errors**: Check `pass_if` syntax in registry

### Debug Mode

Set logging level to DEBUG in `config.yaml`:
```yaml
logging:
  level: DEBUG
```

## License

This project is part of the AWS Live Compliance system for FedRAMP monitoring.

## Contributing

1. Follow existing code patterns
2. Add tests for new functionality
3. Update documentation
4. Ensure all tests pass

