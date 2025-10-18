#!/usr/bin/env python3
"""
Setup Full Compliance Assessment on EC2
"""
import os
import zipfile
from datetime import datetime

def create_full_compliance_setup():
    print("🚀 CREATING FULL COMPLIANCE ASSESSMENT SETUP")
    print("=" * 50)
    
    # Create timestamp for unique package name
    timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
    zip_filename = f"full_compliance_setup_{timestamp}.zip"
    
    print(f"📦 Creating package: {zip_filename}")
    
    # Create zip file with all necessary files
    with zipfile.ZipFile(zip_filename, 'w', zipfile.ZIP_DEFLATED) as zipf:
        # Add all Python files from aws_live
        for root, dirs, files in os.walk('aws_live'):
            for file in files:
                if file.endswith('.py'):
                    file_path = os.path.join(root, file)
                    zipf.write(file_path, file_path)
                    print(f"   ✅ Added: {file_path}")
        
        # Add YAML files
        yaml_files = [
            'aws_live/registry_final.yaml',
            'aws_live/config.yaml',
            'fedramp-moderate-template.yaml'
        ]
        
        for file_path in yaml_files:
            if os.path.exists(file_path):
                zipf.write(file_path, file_path)
                print(f"   ✅ Added: {file_path}")
        
        # Add requirements files
        req_files = [
            'requirements.txt',
            'dev-requirements.txt'
        ]
        
        for file_path in req_files:
            if os.path.exists(file_path):
                zipf.write(file_path, file_path)
                print(f"   ✅ Added: {file_path}")
    
    print(f"✅ Created full compliance package: {zip_filename}")
    
    # Create the main compliance runner script
    compliance_runner = f'''#!/usr/bin/env python3
"""
Full Compliance Assessment Runner for EC2
"""
import os
import sys
import time
import json
import boto3
import logging
from datetime import datetime

# Add aws_live to path
sys.path.append('/home/ec2-user/compliance')

# Import the compliance framework
from aws_live.cli import ComplianceRunner

# Set up logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler('/home/ec2-user/compliance/compliance_assessment.log'),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger(__name__)

def run_full_compliance_assessment():
    """Run the complete compliance assessment"""
    logger.info("🎯 STARTING FULL COMPLIANCE ASSESSMENT")
    logger.info("=" * 60)
    logger.info(f"Start time: {{datetime.now()}}")
    logger.info("This will check all 255+ FedRAMP controls")
    logger.info("Expected duration: 5-6 hours")
    logger.info("=" * 60)
    
    try:
        # Set up environment
        os.environ['AWS_DEFAULT_REGION'] = 'us-east-1'
        os.environ['PYTHONPATH'] = '/home/ec2-user/compliance'
        os.environ['AWS_COMPLIANCE_BUCKET'] = 'aws-compliance-evidence-bucket'
        
        # Initialize the compliance runner
        logger.info("🔧 Initializing compliance runner...")
        runner = ComplianceRunner()
        
        # Run the baseline assessment
        logger.info("🔍 Running baseline compliance assessment...")
        logger.info("This will collect evidence from all AWS services...")
        
        results = runner.run_baseline()
        
        logger.info("✅ Baseline assessment completed successfully!")
        
        # Save results to S3
        logger.info("💾 Saving results to S3...")
        s3 = boto3.client('s3')
        
        # Save detailed results
        results_key = f"results/compliance_assessment_{{datetime.now().strftime('%Y%m%d_%H%M%S')}}.json"
        s3.put_object(
            Bucket='aws-compliance-evidence-bucket',
            Key=results_key,
            Body=json.dumps(results, indent=2, default=str),
            ContentType='application/json'
        )
        
        # Save summary
        summary = {{
            'timestamp': datetime.now().isoformat(),
            'status': 'completed',
            'total_controls': len(results.get('findings', [])),
            'passed_controls': len([f for f in results.get('findings', []) if f.get('status') == 'PASS']),
            'failed_controls': len([f for f in results.get('findings', []) if f.get('status') == 'FAIL']),
            'coverage_percentage': (len([f for f in results.get('findings', []) if f.get('status') == 'PASS']) / len(results.get('findings', [])) * 100) if results.get('findings') else 0
        }}
        
        summary_key = f"results/compliance_summary_{{datetime.now().strftime('%Y%m%d_%H%M%S')}}.json"
        s3.put_object(
            Bucket='aws-compliance-evidence-bucket',
            Key=summary_key,
            Body=json.dumps(summary, indent=2),
            ContentType='application/json'
        )
        
        logger.info(f"✅ Results saved to S3:")
        logger.info(f"   - Results: s3://aws-compliance-evidence-bucket/{{results_key}}")
        logger.info(f"   - Summary: s3://aws-compliance-evidence-bucket/{{summary_key}}")
        
        # Send completion email
        try:
            logger.info("📧 Sending completion email...")
            ses = boto3.client('ses', region_name='us-east-1')
            
            subject = f"Compliance Assessment Completed - {{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}}"
            
            body = f"""
Compliance Assessment Completed Successfully!

📊 Assessment Summary:
- Timestamp: {{datetime.now().isoformat()}}
- Total Controls: {{summary.get('total_controls', 0)}}
- Passed Controls: {{summary.get('passed_controls', 0)}}
- Failed Controls: {{summary.get('failed_controls', 0)}}
- Coverage Percentage: {{summary.get('coverage_percentage', 0):.1f}}%

📁 Results Location:
- S3 Bucket: aws-compliance-evidence-bucket
- Results Path: {{results_key}}
- Summary Path: {{summary_key}}

🔍 Next Steps:
1. Review the detailed results in S3
2. Address any failed controls
3. Run follow-up assessments as needed

Assessment completed at: {{datetime.now()}}
            """
            
            # Send email (you'll need to verify your email in SES first)
            try:
                ses.send_email(
                    Source='compliance@yourdomain.com',  # Replace with verified email
                    Destination={{
                        'ToAddresses': ['your-email@example.com']  # Replace with your email
                    }},
                    Message={{
                        'Subject': {{
                            'Data': subject,
                            'Charset': 'UTF-8'
                        }},
                        'Body': {{
                            'Text': {{
                                'Data': body,
                                'Charset': 'UTF-8'
                            }}
                        }}
                    }}
                )
                logger.info("✅ Email sent successfully!")
                
            except Exception as e:
                logger.warning(f"⚠️ Could not send email (SES not configured): {{e}}")
                logger.info("💡 To enable email notifications:")
                logger.info("   1. Verify your email address in AWS SES console")
                logger.info("   2. Update email addresses in this script")
        
        except Exception as e:
            logger.error(f"❌ Error sending email: {{e}}")
        
        # Final summary
        end_time = datetime.now()
        duration = end_time - datetime.fromisoformat(summary['timestamp'].replace('Z', '+00:00'))
        
        logger.info("🎉 COMPLIANCE ASSESSMENT COMPLETED SUCCESSFULLY!")
        logger.info("=" * 60)
        logger.info(f"Start time: {{datetime.fromisoformat(summary['timestamp'].replace('Z', '+00:00'))}}")
        logger.info(f"End time: {{end_time}}")
        logger.info(f"Duration: {{duration}}")
        logger.info(f"Total controls: {{summary.get('total_controls', 0)}}")
        logger.info(f"Passed controls: {{summary.get('passed_controls', 0)}}")
        logger.info(f"Failed controls: {{summary.get('failed_controls', 0)}}")
        logger.info(f"Coverage: {{summary.get('coverage_percentage', 0):.1f}}%")
        logger.info("=" * 60)
        
    except Exception as e:
        logger.error(f"❌ Unexpected error: {{e}}")
        import traceback
        logger.error(traceback.format_exc())

if __name__ == "__main__":
    run_full_compliance_assessment()
'''
    
    # Save the compliance runner
    with open('full_compliance_runner.py', 'w') as f:
        f.write(compliance_runner)
    
    print("✅ Created full compliance runner: full_compliance_runner.py")
    
    # Create startup script
    startup_script = '''#!/bin/bash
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
'''
    
    with open('start_full_compliance.sh', 'w') as f:
        f.write(startup_script)
    
    print("✅ Created startup script: start_full_compliance.sh")
    
    print("\n📋 FULL COMPLIANCE SETUP INSTRUCTIONS:")
    print("=" * 50)
    print(f"""
   🚀 FULL COMPLIANCE ASSESSMENT READY!
   
   📦 Package: {zip_filename}
   📁 Contains: Complete compliance framework
   
   🚀 STEPS TO DEPLOY ON YOUR EC2:
   
   1. Upload the package to your EC2 instance:
      scp -i compliance-key-20251014-210750.pem {zip_filename} ec2-user@54.172.67.113:/home/ec2-user/compliance/
   
   2. Connect to your EC2 instance:
      ssh -i compliance-key-20251014-210750.pem ec2-user@54.172.67.113
   
   3. On your EC2 instance, run:
      cd /home/ec2-user/compliance
      unzip {zip_filename}
      rm {zip_filename}
      
      # Install dependencies
      pip3 install --user -r requirements.txt
      
      # Set up environment
      export AWS_DEFAULT_REGION=us-east-1
      export PYTHONPATH=/home/ec2-user/compliance
      export AWS_COMPLIANCE_BUCKET=aws-compliance-evidence-bucket
      
      # Make scripts executable
      chmod +x *.sh *.py
      
      # Update email addresses (replace with your emails)
      sed -i 's/compliance@yourdomain.com/your-source-email@domain.com/g' full_compliance_runner.py
      sed -i 's/your-email@example.com/your-destination-email@domain.com/g' full_compliance_runner.py
      
      # Start the full compliance assessment
      ./start_full_compliance.sh
      
      # Monitor progress
      ./monitor_compliance.sh
      tail -f compliance_assessment.log
   
   🎯 WHAT THIS DOES:
   - Collects evidence from ALL AWS services
   - Evaluates ALL 255+ FedRAMP controls
   - Saves detailed results to S3
   - Sends email notification when complete
   - Runs for 5-6 hours
""")
    
    return zip_filename

if __name__ == "__main__":
    create_full_compliance_setup()
