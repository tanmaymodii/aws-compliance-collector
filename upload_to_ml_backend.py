#!/usr/bin/env python3
import sys
sys.path.append('.')
import boto3
import json
import requests
from datetime import datetime, timezone
import os

# Configuration
ML_BACKEND_URL = os.getenv('ML_BACKEND_URL', 'http://your-ml-backend.com')
ML_BACKEND_API_KEY = os.getenv('ML_BACKEND_API_KEY', 'your-api-key')

def upload_existing_findings():
    """
    Upload existing compliance findings to ML backend
    """
    print('📤 Uploading existing compliance findings to ML backend...')
    
    # Get control files from S3
    s3 = boto3.client('s3')
    bucket_name = 'aws-compliance-evidence-bucket'
    findings_prefix = 'findings/20251018T220901Z/'
    
    # List all control files
    response = s3.list_objects_v2(Bucket=bucket_name, Prefix=findings_prefix)
    control_files = []
    
    for obj in response.get('Contents', []):
        if obj['Key'].endswith('.json'):
            control_id = obj['Key'].split('/')[-1].replace('.json', '')
            control_files.append({
                'control_id': control_id,
                's3_uri': f's3://{bucket_name}/{obj["Key"]}',
                'size_bytes': obj['Size']
            })
    
    print(f'📊 Found {len(control_files)} control files to upload')
    
    # Upload each file
    uploaded_count = 0
    failed_count = 0
    
    for i, control_file in enumerate(control_files):
        try:
            print(f'  Uploading {i+1}/{len(control_files)}: {control_file["control_id"]}')
            
            # Download from S3
            control_key = control_file['s3_uri'].replace(f's3://{bucket_name}/', '')
            response = s3.get_object(Bucket=bucket_name, Key=control_key)
            file_content = response['Body'].read()
            
            # Upload to ML backend
            files = {
                'evidence_file': (control_file['control_id'] + '.json', file_content, 'application/json')
            }
            
            data = {
                'control_id': control_file['control_id'],
                'file_size': control_file['size_bytes'],
                'upload_timestamp': datetime.now(timezone.utc).isoformat(),
                'source': 'aws-compliance-collector'
            }
            
            headers = {
                'Authorization': f'Bearer {ML_BACKEND_API_KEY}',
                'X-Evidence-Source': 'aws-compliance-collector'
            }
            
            # Upload to EvidenceManager
            ml_response = requests.post(
                f'{ML_BACKEND_URL}/api/evidence/upload',
                files=files,
                data=data,
                headers=headers,
                timeout=30
            )
            
            if ml_response.status_code == 200:
                uploaded_count += 1
                print(f'    ✅ Success')
            else:
                failed_count += 1
                print(f'    ❌ Failed: {ml_response.status_code} - {ml_response.text}')
                
        except Exception as e:
            failed_count += 1
            print(f'    ❌ Error: {e}')
    
    print(f'\n📊 Upload Summary:')
    print(f'  ✅ Uploaded: {uploaded_count}')
    print(f'  ❌ Failed: {failed_count}')
    print(f'  📁 Total: {len(control_files)}')
    
    return uploaded_count, failed_count

if __name__ == '__main__':
    print('🚀 Starting manual upload to ML backend...')
    print(f'📡 ML Backend URL: {ML_BACKEND_URL}')
    print(f'🔑 API Key: {"*" * len(ML_BACKEND_API_KEY) if ML_BACKEND_API_KEY else "Not set"}')
    print('')
    
    uploaded, failed = upload_existing_findings()
    
    if uploaded > 0:
        print(f'\n🎉 Successfully uploaded {uploaded} control files to your ML backend!')
        print('🧠 Your Compliance Neuron should now be processing the evidence...')
    else:
        print('\n❌ No files were uploaded. Check your ML backend configuration.')
