# AWS Nitro Enclave - Complete Setup & Implementation

A comprehensive, production-ready solution for secure private key management using AWS Nitro Enclaves. This project demonstrates hardware-enforced isolation with encryption, secure storage, and automatic resource management.

## 🔒 Security Features

- **Hardware-Level Isolation**: AWS Nitro Enclaves provide hardware-enforced isolation
- **Envelope Encryption**: AWS KMS for key management and encryption
- **Secure Storage**: S3 stores only encrypted data with versioning
- **Secure Communication**: VSOCK for encrypted host-enclave communication
- **Defense in Depth**: Multi-layer security architecture
- **Zero Trust Model**: Private keys NEVER leave the enclave unencrypted

## 📋 Table of Contents

1. [Architecture](#architecture)
2. [Prerequisites](#prerequisites)
3. [AWS Infrastructure Setup](#aws-infrastructure-setup)
4. [EC2 Instance Configuration](#ec2-instance-configuration)
5. [Application Deployment](#application-deployment)
6. [Testing & Validation](#testing--validation)
7. [Troubleshooting](#troubleshooting)
8. [Security Best Practices](#security-best-practices)

## 🏗 Architecture

```
┌─────────────────────────────────────────────────────┐
│                 EC2 Instance (Parent)               │
│                                                     │
│  ┌────────────────────────────────────────────┐   │
│  │          Flask Web API (Port 8080)         │   │
│  │  - Handles user requests                   │   │
│  │  - Manages enclave lifecycle               │   │
│  │  - Stores encrypted keys in S3             │   │
│  └────────────────────────────────────────────┘   │
│                        │ VSOCK                      │
│                        ▼                            │
│  ┌────────────────────────────────────────────┐   │
│  │   AWS Nitro Enclave (Isolated)             │   │
│  │  - Hardware-enforced isolation             │   │
│  │  - Generates/manages private keys          │   │
│  │  - Decrypts keys from S3                   │   │
│  │  - Never exports unencrypted keys          │   │
│  └────────────────────────────────────────────┘   │
│                                                     │
└─────────────────────────────────────────────────────┘
         │              │              │
         ▼              ▼              ▼
      AWS KMS        AWS S3         IAM Roles
   (Encrypt/      (Store Keys)    (Permissions)
    Decrypt)
```

## 📦 Technology Stack

| Component | Technology | Purpose |
|-----------|-----------|---------|
| Compute | AWS EC2 with Nitro Enclaves | Secure computation environment |
| Security | AWS KMS | Hardware Security Module for key encryption |
| Storage | AWS S3 | Persistent encrypted key storage |
| Runtime | Python 3.8+ | Application development language |
| Web Framework | Flask | HTTP API server |
| Containerization | Docker | Package enclave application |
| Communication | VSOCK | Secure host-enclave communication |

## ✅ Prerequisites

### AWS Account Requirements

- AWS Account with administrative privileges
- AWS CLI installed and configured
- Billing setup for AWS services
- Region support for Nitro Enclaves (this guide uses `ap-southeast-1`)

### EC2 Instance Requirements

**Critical Requirements:**
- Instance Type: `m5.large` or higher (Nitro-enabled)
  - Supported types: m5, m5d, m5dn, r5, c5 series
- Operating System: Amazon Linux 2023
- Nitro Enclaves: Must be enabled (cannot be changed after launch)
- Memory: Minimum 8GB (4GB host + 4GB enclave)
- Storage: 20GB EBS volume

### Local Machine Requirements

- Git installed
- SSH key pair for EC2 access
- curl or Postman for API testing
- Text editor (VS Code, nano, vim)

## 🚀 AWS Infrastructure Setup

### Step 1: Create KMS Key

The KMS key is essential for secure encryption of private keys.

```bash
# Create KMS key
aws kms create-key \
    --description "Nitro Enclave Private Key Encryption Master Key" \
    --region ap-southeast-1 \
    --query 'KeyMetadata.KeyId' \
    --output text
```

**Expected Output:**
```
a9c2e1e0-215f-4120-98ec-9f06b6ffe933
```

⚠️ **IMPORTANT**: Save this Key ID! You'll need it throughout the setup.

### Create KMS Key Alias

```bash
# Create alias for easier key management
aws kms create-alias \
    --alias-name alias/enclave-app-final \
    --target-key-id a9c2e1e0-215f-4120-98ec-9f06b6ffe933
```

### Step 2: Create S3 Bucket

```bash
# Create S3 bucket for storing encrypted private keys
aws s3 mb s3://nitro-final-buckett --region ap-southeast-1

# Enable versioning for backup protection
aws s3api put-bucket-versioning \
    --bucket nitro-final-buckett \
    --versioning-configuration Status=Enabled

# Enable server-side encryption
aws s3api put-bucket-encryption \
    --bucket nitro-final-buckett \
    --server-side-encryption-configuration '{
        "Rules": [
            {
                "ApplyServerSideEncryptionByDefault": {
                    "SSEAlgorithm": "AES256"
                }
            }
        ]
    }'

# Verify bucket was created
aws s3 ls | grep nitro-final-buckett
```

### Step 3: Create IAM Role for EC2

**Create Trust Policy:**
```bash
cat > trust-policy.json << 'EOF'
{
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {
                "Service": "ec2.amazonaws.com"
            },
            "Action": "sts:AssumeRole"
        }
    ]
}
EOF
```

**Create IAM Role:**
```bash
aws iam create-role \
    --role-name nitrorole \
    --assume-role-policy-document file://trust-policy.json \
    --description "Role for Nitro Enclave EC2 instances"
```

**Create IAM Policy:**
```bash
cat > nitro-policy.json << 'EOF'
{
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "KMSKeyAccess",
            "Effect": "Allow",
            "Action": [
                "kms:Decrypt",
                "kms:Encrypt", 
                "kms:GenerateDataKey",
                "kms:DescribeKey",
                "kms:GetKeyPolicy"
            ],
            "Resource": "arn:aws:kms:ap-southeast-1:YOUR_ACCOUNT_ID:key/YOUR_KEY_ID"
        },
        {
            "Sid": "S3BucketAccess",
            "Effect": "Allow",
            "Action": [
                "s3:ListBucket",
                "s3:GetBucketLocation"
            ],
            "Resource": "arn:aws:s3:::nitro-final-buckett"
        },
        {
            "Sid": "S3ObjectAccess",
            "Effect": "Allow",
            "Action": [
                "s3:GetObject",
                "s3:PutObject",
                "s3:DeleteObject"
            ],
            "Resource": "arn:aws:s3:::nitro-final-buckett/*"
        }
    ]
}
EOF

# Create policy
aws iam create-policy \
    --policy-name nitro-enclave-policy \
    --policy-document file://nitro-policy.json \
    --description "Policy for Nitro Enclave KMS and S3 access"

# Attach policy to role
aws iam attach-role-policy \
    --role-name nitrorole \
    --policy-arn arn:aws:iam::YOUR_ACCOUNT_ID:policy/nitro-enclave-policy

# Create instance profile
aws iam create-instance-profile \
    --instance-profile-name nitro-instance-profile

# Add role to instance profile
aws iam add-role-to-instance-profile \
    --instance-profile-name nitro-instance-profile \
    --role-name nitrorole
```

### Step 4: Update KMS Key Policy

```bash
aws kms put-key-policy \
    --key-id YOUR_KEY_ID \
    --policy-name default \
    --policy '{
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "Enable IAM User Permissions",
                "Effect": "Allow",
                "Principal": {"AWS": "arn:aws:iam::YOUR_ACCOUNT_ID:root"},
                "Action": "kms:*",
                "Resource": "*"
            },
            {
                "Sid": "Allow Nitro Role",
                "Effect": "Allow",
                "Principal": {"AWS": "arn:aws:iam::YOUR_ACCOUNT_ID:role/nitrorole"},
                "Action": [
                    "kms:Encrypt",
                    "kms:Decrypt",
                    "kms:GenerateDataKey",
                    "kms:DescribeKey"
                ],
                "Resource": "*"
            }
        ]
    }'
```

## 💻 EC2 Instance Configuration

### Step 5: Launch EC2 Instance

⚠️ **CRITICAL**: You MUST enable Nitro Enclaves when launching the instance. This cannot be changed after launch.

**Via AWS CLI:**
```bash
aws ec2 run-instances \
    --image-id ami-0497a974f8d5dcef8 \
    --instance-type m5dn.xlarge \
    --key-name your-key-pair-name \
    --security-group-ids sg-your-security-group-id \
    --iam-instance-profile Name=nitro-instance-profile \
    --enclave-options Enabled=true \
    --block-device-mappings '[{
        "DeviceName": "/dev/xvda",
        "Ebs": {
            "VolumeSize": 20,
            "VolumeType": "gp3"
        }
    }]' \
    --tag-specifications 'ResourceType=instance,Tags=[{
        Key=Name,
        Value=nitro-enclave-server
    }]'
```

**Check Instance Status:**
```bash
aws ec2 describe-instances \
    --filters "Name=tag:Name,Values=nitro-enclave-server" \
    --query 'Reservations[0].Instances[0].{State:State.Name,PublicIP:PublicIpAddress}'
```

### Step 6: Connect to Instance

```bash
ssh -i your-key.pem ec2-user@your-instance-public-ip
```

### Step 7: System Update and Package Installation

```bash
# Update all packages to latest versions
sudo dnf update -y

# Install Docker
sudo dnf install -y docker
sudo systemctl start docker
sudo systemctl enable docker
sudo usermod -aG docker ec2-user

# Install Python and pip
sudo dnf install -y python3-pip

# Install AWS Nitro Enclaves CLI
sudo dnf install -y aws-nitro-enclaves-cli aws-nitro-enclaves-cli-devel

# Install AWS CLI
sudo dnf install -y awscli

# Exit and reconnect for docker group to take effect
exit
```

**Reconnect:**
```bash
ssh -i your-key.pem ec2-user@your-instance-public-ip
```

### Step 8: Configure Nitro Enclaves Service

```bash
# Start Nitro Enclaves Allocator
sudo systemctl start nitro-enclaves-allocator.service
sudo systemctl enable nitro-enclaves-allocator.service

# Check current configuration
cat /etc/nitro_enclaves/allocator.yaml

# Edit configuration (allocate more resources)
sudo nano /etc/nitro_enclaves/allocator.yaml
```

**Update allocator.yaml:**
```yaml
---
# How much memory to allocate for enclaves (in MiB)
memory_mib: 4096
# How many CPUs to reserve for enclaves  
cpu_count: 2
```

**Restart with new configuration:**
```bash
sudo systemctl restart nitro-enclaves-allocator.service
sudo systemctl status nitro-enclaves-allocator.service
```

### Step 9: Verify Nitro Enclaves Setup

```bash
# Check Nitro Enclaves device file
ls -al /dev/nitro_enclaves

# Check hugepages allocation
cat /proc/meminfo | grep -i huge

# Test Nitro CLI functionality
nitro-cli --version
nitro-cli describe-enclaves
```

### Step 10: Configure AWS Access

```bash
# Configure AWS credentials
aws configure
```

Enter the following when prompted:
- AWS Access Key ID: `your-access-key`
- AWS Secret Access Key: `your-secret-key`
- Default region name: `ap-southeast-1`
- Default output format: `json`

**Test AWS Access:**
```bash
# Test KMS access
aws kms describe-key --key-id YOUR_KEY_ID

# Test S3 access  
aws s3 ls s3://nitro-final-buckett/

# Verify IAM role
aws sts get-caller-identity
```

## 📂 Application Deployment

### Directory Structure

```
nitro-enclave-project/
├── README.md
├── .gitignore
├── enclave-app/
│   ├── Dockerfile
│   ├── requirements.txt
│   ├── enclave_main.py
│   └── vsock_utils.py
├── parent-app/
│   ├── config.py
│   ├── main.py
│   ├── requirements.txt
│   └── utils.py
└── docs/
    ├── SETUP_GUIDE.md
    ├── API_DOCUMENTATION.md
    └── TROUBLESHOOTING.md
```

### Configuration Setup

**Update `parent-app/config.py`:**
```python
import os

# AWS Configuration
AWS_REGION = "ap-southeast-1"
KMS_KEY_ID = "YOUR_KEY_ID"
S3_BUCKET_NAME = "nitro-final-buckett"
S3_KEY_PREFIX = "user_keys/"

# Nitro Enclave Configuration
ENCLAVE_CID = 16  # Standard CID for Nitro Enclaves
ENCLAVE_PORT = 5000

# Flask Configuration
FLASK_HOST = "0.0.0.0"
FLASK_PORT = 8080
FLASK_DEBUG = False

# Application Settings
INACTIVITY_TIMEOUT = 300  # 5 minutes
MAX_USERS = 100
```

### Build Enclave Image

```bash
cd ~/nitro-enclave-project

# Build Docker image for enclave
cd enclave-app
docker build -t enclave-app:latest .

# Create Nitro Enclave Image
nitro-cli build-enclave \
    --docker-uri enclave-app:latest \
    --output-file enclave.eif \
    --signing-certificate enclave.crt \
    --signing-key enclave.key \
    --private-key-uri kms://YOUR_KEY_ID
```

### Deploy Application

```bash
# Install parent app dependencies
cd ../parent-app
pip3 install -r requirements.txt --user

# Run Flask API and enclave
python3 main.py
```

The Flask API will be available at: `http://your-instance-ip:8080`

## 🧪 Testing & Validation

### Test User 1 (First Time - Creates New Key)

```bash
curl -X POST http://your-instance-ip:8080/process \
  -H "Content-Type: application/json" \
  -d '{
    "user_id": "user1",
    "message": "Hello from user1"
  }'
```

**Expected Response:**
```json
{
  "status": "success",
  "message": "Key created and processed",
  "user_id": "user1",
  "timestamp": "2025-01-07T10:30:00Z"
}
```

### Test User 1 (Second Time - Retrieves Same Key)

```bash
curl -X POST http://your-instance-ip:8080/process \
  -H "Content-Type: application/json" \
  -d '{
    "user_id": "user1",
    "message": "Hello again from user1"
  }'
```

Expected result: Key retrieved from S3 and decrypted successfully.

### Test User 2 (Creates New Key)

```bash
curl -X POST http://your-instance-ip:8080/process \
  -H "Content-Type: application/json" \
  -d '{
    "user_id": "user2",
    "message": "Hello from user2"
  }'
```

### Check System Status

```bash
curl http://your-instance-ip:8080/status
```

### Verify S3 Storage

```bash
aws s3 ls s3://nitro-final-buckett/user_keys/ --recursive
```

## 🔧 Troubleshooting

### Nitro Enclaves Not Starting

```bash
# Check kernel modules
lsmod | grep nitro

# Check allocator logs
sudo journalctl -u nitro-enclaves-allocator -n 50

# Check hugepages
cat /proc/meminfo | grep Huge

# Check device file permissions
ls -al /dev/nitro_enclaves
```

### Docker Issues

```bash
# Add user to docker group
sudo usermod -aG docker ec2-user

# Restart Docker daemon
sudo systemctl restart docker

# Check Docker status
sudo systemctl status docker
```

### AWS Connection Issues

```bash
# Verify IAM role attachment
aws sts get-caller-identity

# Check KMS access
aws kms describe-key --key-id YOUR_KEY_ID

# Check S3 access
aws s3 ls s3://nitro-final-buckett/

# Check IAM permissions
aws iam list-attached-role-policies --role-name nitrorole
```

### Enclave Build Failures

```bash
# Check Docker image
docker images | grep enclave-app

# Verify enclave image
nitro-cli describe-enclaves

# Check enclave logs
sudo journalctl -u nitro-cli -n 50
```

## 🔐 Security Best Practices

1. **Principle of Least Privilege**: Grant only necessary IAM permissions
2. **Key Rotation**: Regularly rotate KMS keys
3. **Audit Logging**: Enable CloudTrail for all API calls
4. **Encryption in Transit**: Use TLS for all communications
5. **Encryption at Rest**: All data stored encrypted
6. **Network Isolation**: Use security groups to restrict access
7. **Monitoring**: Set up CloudWatch alarms for suspicious activity
8. **Access Control**: Use MFA for AWS console access

## 📝 Environment Variables

Create a `.env` file (never commit to Git):

```bash
# AWS Configuration
export AWS_REGION="ap-southeast-1"
export KMS_KEY_ID="YOUR_KEY_ID"
export S3_BUCKET_NAME="nitro-final-buckett"
export AWS_ACCESS_KEY_ID="YOUR_ACCESS_KEY"
export AWS_SECRET_ACCESS_KEY="YOUR_SECRET_KEY"

# Application Configuration
export FLASK_ENV="production"
export FLASK_PORT="8080"
```

**Load environment variables:**
```bash
source .env
```

## 📚 API Documentation

### POST /process

Processes a request and manages private keys securely.

**Request:**
```json
{
  "user_id": "user1",
  "message": "Your message here"
}
```

**Response:**
```json
{
  "status": "success",
  "message": "Key processed",
  "user_id": "user1",
  "timestamp": "2025-01-07T10:30:00Z"
}
```

### GET /status

Returns system status and enclave information.

**Response:**
```json
{
  "status": "healthy",
  "enclave_running": true,
  "active_users": 2,
  "uptime": "2 hours"
}
```

### GET /metrics

Returns performance metrics.

**Response:**
```json
{
  "requests_processed": 150,
  "avg_response_time": 250,
  "errors": 0
}
```

## 🚢 Deployment Checklist

- [ ] AWS account created and configured
- [ ] KMS key created and configured
- [ ] S3 bucket created with versioning and encryption
- [ ] IAM role and policies created
- [ ] EC2 instance launched with Nitro Enclaves enabled
- [ ] All packages installed and updated
- [ ] Nitro Enclaves service running
- [ ] AWS credentials configured on EC2
- [ ] Enclave Docker image built
- [ ] Parent application deployed
- [ ] System tested with multiple users
- [ ] Logs reviewed for any errors
- [ ] Security group properly configured
- [ ] CloudTrail logging enabled
- [ ] CloudWatch alarms set up

## 🤝 Contributing

1. Fork the repository
2. Create a feature branch (`git checkout -b feature/AmazingFeature`)
3. Commit changes (`git commit -m 'Add some AmazingFeature'`)
4. Push to branch (`git push origin feature/AmazingFeature`)
5. Open a Pull Request

## ⚠️ Important Security Notes

- **NEVER** commit AWS credentials to Git
- **NEVER** hardcode sensitive values in code
- **ALWAYS** use IAM roles for EC2 instances
- **ALWAYS** enable encryption for all data
- **ALWAYS** use least privilege permissions
- **ALWAYS** monitor and audit all access

## 📞 Support

For issues or questions:
1. Check the [Troubleshooting](#troubleshooting) section
2. Review AWS Nitro Enclaves documentation
3. Check CloudWatch logs
4. Open an issue on GitHub

## 📄 License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

## 🙏 Acknowledgments

- AWS Nitro Enclaves Team
- AWS KMS Team
- Flask Framework Community

## 📞 Contact

For detailed support and consultation, please refer to AWS documentation:
- [AWS Nitro Enclaves Documentation](https://docs.aws.amazon.com/enclaves/)
- [AWS KMS Documentation](https://docs.aws.amazon.com/kms/)
- [AWS S3 Documentation](https://docs.aws.amazon.com/s3/)

---

**Last Updated**: January 7, 2025
**Version**: 1.0.0
**Status**: Production Ready
