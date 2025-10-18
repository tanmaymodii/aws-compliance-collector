# AWS Compliance Collector

A comprehensive AWS compliance assessment tool that collects evidence for 252 FedRAMP controls and integrates with ML backends for automated compliance analysis.

## 🎯 Features

- **252 FedRAMP Controls**: Complete coverage of FedRAMP Moderate controls
- **Evidence Collection**: Automated collection from 15+ AWS services
- **File Splitting**: Intelligent splitting of large evidence files by control
- **S3 Storage**: Scalable evidence storage with metadata
- **SNS Notifications**: Real-time notifications for new findings
- **ML Integration**: Ready-to-use integration with ML backends
- **Parallel Processing**: Efficient processing of control-specific files

## 📊 Current Status

- ✅ **3,617 findings** collected and processed
- ✅ **221 control files** created (some controls had no findings)
- ✅ **2.8GB total** split across individual files
- ✅ **S3 storage** configured and working
- ✅ **SNS notifications** active
- 🔄 **ML backend integration** ready

## 🚀 Quick Start

### Prerequisites
- Python 3.7+
- AWS CLI configured
- PostgreSQL database
- Required Python packages (see requirements.txt)

### Installation
```bash
# Clone repository
git clone https://github.com/yourusername/aws-compliance-collector.git
cd aws-compliance-collector

# Install dependencies
pip install -r requirements.txt

# Configure AWS credentials
aws configure

# Set up database
python3 setup_postgres.py
```

### Run Compliance Assessment
```bash
# Run full assessment
python3 aws_live/cli.py

# Or run specific collectors
python3 -c "from aws_live.cli import ComplianceRunner; runner = ComplianceRunner(); runner.run_baseline()"
```

## 🔧 ML Backend Integration

### Manual Upload
```bash
# Set your ML backend details
export ML_BACKEND_URL="http://your-ml-backend.com"
export ML_BACKEND_API_KEY="your-api-key"

# Upload all control files
python3 upload_to_ml_backend.py
```

### Real-time Integration
```bash
# Start webhook server
python3 ml_integration_webhook.py

# Subscribe SNS to your webhook
aws sns subscribe \
  --topic-arn arn:aws:sns:us-east-1:957103508532:compliance-findings-ready \
  --protocol https \
  --notification-endpoint https://your-webhook-server.com/webhook/compliance
```

## 📁 Project Structure

```
aws-compliance-collector/
├── aws_live/                    # Main compliance collector
│   ├── cli.py                   # Command-line interface
│   ├── collectors/              # AWS service collectors
│   ├── storage/                 # Evidence storage (S3, PostgreSQL)
│   ├── evaluator/              # Control evaluation logic
│   └── registry_final.yaml     # 252 FedRAMP controls
├── ml_integration_webhook.py    # Real-time ML integration
├── upload_to_ml_backend.py      # Manual ML upload
├── ML_INTEGRATION_SETUP.md      # Integration instructions
└── requirements.txt             # Python dependencies
```

## 📊 Evidence Structure

### S3 Storage
```
s3://aws-compliance-evidence-bucket/
├── evidence/                    # Raw evidence files
│   └── 957103508532/us-east-1/unknown/unknown/
│       ├── iam/2025-10-18T21:43:34Z.json
│       ├── s3/2025-10-18T21:43:40Z.json
│       └── ...
└── findings/                    # Control-specific files
    └── 20251018T220901Z/
        ├── AC-2-Account-Management-Group-Check.json
        ├── AC-2(3)-Inactive-Accounts.json
        └── ... (221 control files)
```

### Control File Format
```json
{
  "run_id": "20251018T220901Z",
  "control_id": "AC-2-Account-Management-Group-Check",
  "account_id": "957103508532",
  "region": "us-east-1",
  "findings_count": 115,
  "findings": [
    {
      "resource_arn": "arn:aws:iam::957103508532:user/example",
      "resource_type": "aws.iam.user",
      "status": "FAIL",
      "evidence": {...},
      "created_at": "2025-10-18T21:43:34Z"
    }
  ],
  "created_at": "2025-10-18T22:34:58Z"
}
```

## 🔧 Configuration

### AWS Services
- **IAM**: User management, policies, roles
- **S3**: Bucket policies, encryption, access
- **EC2**: Instances, security groups, monitoring
- **RDS**: Database configurations, encryption
- **KMS**: Key management, rotation
- **CloudTrail**: Logging and monitoring
- **SecurityHub**: Security findings
- **GuardDuty**: Threat detection
- **WAF**: Web application firewall
- **Route53**: DNS security
- **SSM**: Systems management
- **Config**: Configuration compliance
- **CloudWatch**: Logs and metrics

### Database Schema
- **findings**: Individual compliance findings
- **resources**: AWS resource metadata
- **evidence**: Evidence file references

## 📈 Performance

- **Processing Time**: ~7 minutes for full assessment
- **File Sizes**: 611 bytes to 135MB per control
- **Parallel Processing**: Each control processed independently
- **Memory Usage**: Efficient streaming for large files
- **Storage**: Optimized S3 structure for fast retrieval

## 🤝 Contributing

1. Fork the repository
2. Create a feature branch
3. Make your changes
4. Add tests if applicable
5. Submit a pull request

## 📄 License

This project is licensed under the MIT License - see the LICENSE file for details.

## 🆘 Support

For issues and questions:
- Create an issue in this repository
- Check the troubleshooting section in ML_INTEGRATION_SETUP.md
- Review the logs in compliance_run.log

## 🎯 Roadmap

- [ ] Additional compliance frameworks (SOC2, PCI-DSS)
- [ ] Real-time monitoring dashboard
- [ ] Advanced ML model integration
- [ ] Multi-account support
- [ ] Custom control definitions
