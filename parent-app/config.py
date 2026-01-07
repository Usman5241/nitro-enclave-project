import os

# AWS Configuration
AWS_REGION = "ap-southeast-1"
KMS_KEY_ID = "a9c2e1e0-215f-4120-98ec-9f06b6ffe933"  # Replace with your KMS key ID
S3_BUCKET = "nitro-final-buckett"  # Replace with your S3 bucket

# Enclave Configuration
ENCLAVE_CID = 16
ENCLAVE_PORT = 5000
ENCLAVE_TIMEOUT = 300  # 5 minutes

# Proxy Configuration
VSOCK_PROXY_PORT = 8000  # Port for AWS proxy service
KMS_PROXY_PORT = 8001    # HTTP proxy port (if needed)

# Server Configuration
SERVER_HOST = "0.0.0.0"
SERVER_PORT = 8080
