# ML Backend Integration Setup

## 🎯 Overview
This integration connects your AWS compliance collector with your ML backend's EvidenceManager and Compliance Neuron.

## 📋 Prerequisites
1. Your ML backend running and accessible
2. EvidenceManager API endpoint: `/api/evidence/upload`
3. API key for authentication
4. Webhook server (optional, for real-time integration)

## 🚀 Setup Steps

### Step 1: Configure Your ML Backend
Set environment variables:
```bash
export ML_BACKEND_URL="http://your-actual-ml-backend.com"
export ML_BACKEND_API_KEY="your-actual-api-key"
```

### Step 2: Test Connection
```bash
# Test ML backend connectivity
curl -H "Authorization: Bearer YOUR_API_KEY" \
     http://your-ml-backend.com/api/health
```

### Step 3: Manual Upload (Immediate)
```bash
# Upload existing findings
python3 upload_to_ml_backend.py
```

### Step 4: Real-time Integration (Optional)
```bash
# Start webhook server
python3 ml_integration_webhook.py

# Subscribe SNS to your webhook
aws sns subscribe \
  --topic-arn arn:aws:sns:us-east-1:957103508532:compliance-findings-ready \
  --protocol https \
  --notification-endpoint https://your-webhook-server.com/webhook/compliance
```

## 📊 What Happens Automatically

### 1. Evidence Processing
- Each control file gets uploaded to EvidenceManager
- File format: `{control_id}.json`
- Content: Findings for that specific control

### 2. Compliance Neuron Activation
- Automatically triggers at lines 81-106 in your code
- Processes new evidence for learning
- Updates compliance models

### 3. Model Updates
- Neuron decides whether to retrain models
- Based on new evidence patterns
- Continuous learning from compliance data

### 4. Semantic Indexing
- Evidence gets indexed for search
- Enables semantic search across findings
- Improves compliance analysis

## 🔧 API Endpoints

### Evidence Upload
```
POST /api/evidence/upload
Content-Type: multipart/form-data
Authorization: Bearer {api_key}

Files:
- evidence_file: {control_id}.json

Data:
- control_id: string
- file_size: number
- upload_timestamp: ISO string
- source: "aws-compliance-collector"
```

### Expected Response
```json
{
  "status": "success",
  "control_id": "AC-2-Account-Management",
  "findings_processed": 115,
  "neuron_triggered": true,
  "model_update_required": false
}
```

## 📁 File Structure
```
s3://aws-compliance-evidence-bucket/findings/20251018T220901Z/
├── AC-2-Account-Management-Group-Check.json
├── AC-2(3)-Inactive-Accounts.json
├── SC-12-KMS-CMK-Rotation-API.json
└── ... (218 more control files)
```

## 🎯 Benefits
- **Parallel Processing**: Each control processed independently
- **Real-time Learning**: Immediate model updates
- **Scalable**: Handles 221 control files efficiently
- **Searchable**: Semantic indexing for compliance analysis
- **Automated**: No manual intervention required

## 🚨 Troubleshooting
1. Check ML backend connectivity
2. Verify API key permissions
3. Monitor webhook server logs
4. Check SNS subscription status

## 📈 Integration Flow

```
AWS Compliance Collector
         ↓
   Evidence Collection
         ↓
   File Splitting (221 files)
         ↓
   S3 Storage + SNS Notification
         ↓
   Your ML Backend Webhook
         ↓
   EvidenceManager Processing
         ↓
   Compliance Neuron (lines 81-106)
         ↓
   Model Updates + Semantic Indexing
```

## 🔄 Real-time vs Manual

### Real-time Integration
- **Webhook server** receives SNS notifications
- **Automatic upload** when new findings are ready
- **Zero latency** - immediate processing
- **Best for**: Production environments

### Manual Upload
- **One-time upload** of existing findings
- **Full control** over timing
- **Easy testing** and debugging
- **Best for**: Initial setup and testing

## 📊 Current Status
- ✅ **221 control files** ready for upload
- ✅ **3,617 findings** processed and split
- ✅ **S3 storage** configured
- ✅ **SNS notifications** working
- 🔄 **ML backend integration** ready to configure
