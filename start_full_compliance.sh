#!/bin/bash
# Full Compliance Assessment Startup Script

echo "🚀 Starting Full Compliance Assessment on EC2"
echo "============================================="

# Change to compliance directory
cd /home/ec2-user/compliance

# Set environment variables
export AWS_DEFAULT_REGION=us-east-1
export PYTHONPATH=/home/ec2-user/compliance
export AWS_COMPLIANCE_BUCKET=aws-compliance-evidence-bucket

# Run the full compliance assessment in background
echo "🔍 Starting full compliance assessment..."
echo "This will check all 255+ FedRAMP controls"
echo "Expected duration: 5-6 hours"
echo ""

nohup python3 full_compliance_runner.py > compliance_assessment.log 2>&1 &

# Get the process ID
PID=$!
echo $PID > compliance_assessment.pid

echo "✅ Full compliance assessment started with PID: $PID"
echo "📝 Log file: compliance_assessment.log"
echo "⏰ Expected duration: 5-6 hours"
echo "📧 You will receive an email when complete"
echo ""
echo "📊 Monitor progress with:"
echo "   ./monitor_compliance.sh"
echo "   tail -f compliance_assessment.log"
