#!/bin/bash
# Monitor Compliance Assessment Script

echo "🔍 COMPLIANCE ASSESSMENT MONITOR"
echo "================================="

# Check if compliance assessment is running
if [ -f "compliance_assessment.pid" ]; then
    PID=$(cat compliance_assessment.pid)
    if ps -p $PID > /dev/null 2>&1; then
        echo "✅ Compliance assessment is RUNNING (PID: $PID)"
        echo "📊 Process info:"
        ps -p $PID -o pid,ppid,cmd,etime,pcpu,pmem
        echo ""
        echo "📝 Recent log entries:"
        tail -10 compliance_assessment.log
        echo ""
        echo "📁 S3 Results:"
        aws s3 ls s3://aws-compliance-evidence-bucket/results/ --recursive | tail -5
    else
        echo "❌ Compliance assessment is NOT running"
        echo "📝 Last log entries:"
        tail -20 compliance_assessment.log
    fi
else
    echo "❌ No compliance assessment PID file found"
    echo "📝 Available log files:"
    ls -la *.log 2>/dev/null || echo "No log files found"
fi

echo ""
echo "🔧 Commands:"
echo "  View live logs: tail -f compliance_assessment.log"
echo "  Check S3 results: aws s3 ls s3://aws-compliance-evidence-bucket/results/"
echo "  Kill process: kill \$(cat compliance_assessment.pid)"
