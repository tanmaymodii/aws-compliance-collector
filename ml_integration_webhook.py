#!/usr/bin/env python3
import sys
sys.path.append('.')
import boto3
import json
import requests
from datetime import datetime, timezone
from flask import Flask, request, jsonify
import os

app = Flask(__name__)

# Configuration
ML_BACKEND_URL = os.getenv('ML_BACKEND_URL', 'http://your-ml-backend.com')
ML_BACKEND_API_KEY = os.getenv('ML_BACKEND_API_KEY', 'your-api-key')

def upload_evidence_to_ml_backend(control_files, findings_prefix):
    """
    Upload evidence files to your ML backend EvidenceManager
    """
    print(f'📤 Uploading {len(control_files)} control files to ML backend...')
    
    uploaded_files = []
    failed_files = []
    
    for control_file in control_files:
        try:
            # Download file from S3
            s3 = boto3.client('s3')
            bucket_name = 'aws-compliance-evidence-bucket'
            control_key = control_file['s3_uri'].replace(f's3://{bucket_name}/', '')
            
            response = s3.get_object(Bucket=bucket_name, Key=control_key)
            file_content = response['Body'].read()
            
            # Upload to ML backend
            files = {
                'evidence_file': (control_file['control_id'] + '.json', file_content, 'application/json')
            }
            
            data = {
                'control_id': control_file['control_id'],
                'findings_count': control_file['findings_count'],
                'file_size': control_file['size_bytes'],
                'upload_timestamp': datetime.now(timezone.utc).isoformat()
            }
            
            headers = {
                'Authorization': f'Bearer {ML_BACKEND_API_KEY}',
                'X-Evidence-Source': 'aws-compliance-collector'
            }
            
            # Upload to your EvidenceManager endpoint
            ml_response = requests.post(
                f'{ML_BACKEND_URL}/api/evidence/upload',
                files=files,
                data=data,
                headers=headers,
                timeout=30
            )
            
            if ml_response.status_code == 200:
                uploaded_files.append({
                    'control_id': control_file['control_id'],
                    'status': 'success',
                    'ml_response': ml_response.json()
                })
                print(f'  ✅ {control_file["control_id"]}: Uploaded successfully')
            else:
                failed_files.append({
                    'control_id': control_file['control_id'],
                    'status': 'failed',
                    'error': ml_response.text
                })
                print(f'  ❌ {control_file["control_id"]}: Upload failed - {ml_response.status_code}')
                
        except Exception as e:
            failed_files.append({
                'control_id': control_file['control_id'],
                'status': 'error',
                'error': str(e)
            })
            print(f'  ❌ {control_file["control_id"]}: Error - {e}')
    
    return {
        'uploaded_files': uploaded_files,
        'failed_files': failed_files,
        'total_uploaded': len(uploaded_files),
        'total_failed': len(failed_files)
    }

@app.route('/webhook/compliance', methods=['POST'])
def compliance_webhook():
    """
    Webhook endpoint to receive compliance findings from SNS
    """
    try:
        # Parse SNS message
        sns_message = request.get_json()
        
        if 'Message' in sns_message:
            message = json.loads(sns_message['Message'])
            
            if message.get('event_type') == 'compliance.findings_ready':
                print(f'📨 Received compliance findings notification: {message["run_id"]}')
                
                # Extract control files
                control_files = message.get('control_files', [])
                findings_prefix = message.get('findings_prefix', '')
                
                if control_files:
                    # Upload to ML backend
                    upload_result = upload_evidence_to_ml_backend(control_files, findings_prefix)
                    
                    return jsonify({
                        'status': 'success',
                        'message': f'Processed {len(control_files)} control files',
                        'upload_result': upload_result
                    })
                else:
                    return jsonify({
                        'status': 'error',
                        'message': 'No control files found in message'
                    })
            else:
                return jsonify({
                    'status': 'ignored',
                    'message': f'Unknown event type: {message.get("event_type")}'
                })
        else:
            return jsonify({
                'status': 'error',
                'message': 'Invalid SNS message format'
            })
            
    except Exception as e:
        print(f'❌ Webhook error: {e}')
        return jsonify({
            'status': 'error',
            'message': str(e)
        }), 500

@app.route('/health', methods=['GET'])
def health_check():
    return jsonify({'status': 'healthy', 'timestamp': datetime.now(timezone.utc).isoformat()})

if __name__ == '__main__':
    print('🚀 Starting ML Integration Webhook Server...')
    print(f'📡 ML Backend URL: {ML_BACKEND_URL}')
    print(f'🔑 API Key: {"*" * len(ML_BACKEND_API_KEY) if ML_BACKEND_API_KEY else "Not set"}')
    print('🌐 Webhook endpoint: http://localhost:5000/webhook/compliance')
    print('❤️  Health check: http://localhost:5000/health')
    
    app.run(host='0.0.0.0', port=5000, debug=True)
