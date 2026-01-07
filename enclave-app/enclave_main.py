import json
import secrets
import socket
import threading
import time
import logging
import base64
import os
import struct
import boto3
from botocore.exceptions import ClientError
from botocore.config import Config
from cryptography.fernet import Fernet
from vsock_utils import create_vsock_server, send_response, receive_request

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

VSOCK_PORT = 5000
AWS_REGION = "ap-southeast-1"
KMS_KEY_ID = "a9c2e1e0-215f-4120-98ec-9f06b6ffe933"
S3_BUCKET = "nitro-final-buckett"

# KMS Proxy configuration
KMS_PROXY_PORT = 8001
VSOCK_PROXY_PORT = 8000

class SecureSecretManager:
    def __init__(self):
        self.user_keys = {}  # Cache keys per user: {user_id: private_key}
        self.user_fernet_keys = {}  # Fernet keys per user
        self.kms_client = None
        self.s3_client = None
        # Don't initialize AWS clients - we'll use the proxy instead
        logger.info("SecureSecretManager initialized successfully")

    def _request_via_parent(self, action, data):
        """Request AWS operations via parent application"""
        try:
            # Connect to parent application's proxy service
            sock = socket.socket(socket.AF_VSOCK, socket.SOCK_STREAM)
            sock.settimeout(30)
            # Connect to parent (CID 3 is parent)
            sock.connect((3, VSOCK_PROXY_PORT))

            request = {
                'action': action,
                'data': data,
                'timestamp': time.time()
            }

            message = json.dumps(request).encode('utf-8')
            sock.send(struct.pack('!I', len(message)))
            sock.send(message)

            # Receive response
            length_data = sock.recv(4)
            if not length_data:
                return None

            response_length = struct.unpack('!I', length_data)[0]

            response_data = b''
            while len(response_data) < response_length:
                chunk = sock.recv(response_length - len(response_data))
                if not chunk:
                    break
                response_data += chunk

            sock.close()

            if len(response_data) == response_length:
                return json.loads(response_data.decode('utf-8'))

            return None

        except Exception as e:
            logger.error(f"Error requesting via parent: {e}")
            return None

    def _get_attestation_document(self):
        """Get attestation document - simplified version for development"""
        try:
            # Simplified attestation for development/testing
            logger.info("Using simplified attestation document for development")
            return "development_attestation_document"
        except Exception as e:
            logger.warning(f"Could not get attestation document: {e}")
            return "simulated_attestation_doc"

    def _decrypt_kms_data_key_in_enclave(self, encrypted_data_key):
        """Decrypt KMS data key using parent proxy"""
        try:
            attestation_doc = self._get_attestation_document()

            # Request KMS decryption via parent
            response = self._request_via_parent('kms_decrypt', {
                'ciphertext_blob': encrypted_data_key.hex(),
                'attestation_document': attestation_doc
            })

            if response and response.get('success'):
                plaintext = bytes.fromhex(response['plaintext'])
                fernet_key = base64.urlsafe_b64encode(plaintext[:32])
                logger.info("Data key decrypted successfully in enclave")
                return Fernet(fernet_key)
            else:
                logger.error(f"KMS decrypt failed: {response}")
                return None

        except Exception as e:
            logger.error(f"Error decrypting data key in enclave: {e}")
            return None

    def _create_kms_data_key_in_enclave(self):
        """Create new KMS data key via parent proxy"""
        try:
            attestation_doc = self._get_attestation_document()

            # Request KMS data key generation via parent
            response = self._request_via_parent('kms_generate_data_key', {
                'key_id': KMS_KEY_ID,
                'key_spec': 'AES_256',
                'attestation_document': attestation_doc
            })

            if response and response.get('success'):
                plaintext = bytes.fromhex(response['plaintext'])
                ciphertext_blob = bytes.fromhex(response['ciphertext_blob'])

                fernet_key = base64.urlsafe_b64encode(plaintext[:32])
                fernet_instance = Fernet(fernet_key)

                logger.info("New data key created successfully in enclave")
                return fernet_instance, ciphertext_blob
            else:
                logger.error(f"KMS generate data key failed: {response}")
                return None, None

        except Exception as e:
            logger.error(f"Error creating data key in enclave: {e}")
            return None, None

    def _get_s3_key_for_user(self, user_id):
        """Get S3 key path for user"""
        return f"user_keys/{user_id}/encrypted_private_key.bin"

    def _store_encrypted_key_from_enclave(self, user_id, encrypted_private_key, encrypted_data_key):
        """Store encrypted key to S3 via parent proxy"""
        try:
            combined_data = {
                'user_id': user_id,
                'encrypted_data_key': encrypted_data_key.hex(),
                'encrypted_private_key': encrypted_private_key.hex(),
                'created_at': time.time(),
                'enclave_generated': True
            }

            s3_key = self._get_s3_key_for_user(user_id)

            # Request S3 put via parent
            response = self._request_via_parent('s3_put_object', {
                'bucket': S3_BUCKET,
                'key': s3_key,
                'body': json.dumps(combined_data)
            })

            if response and response.get('success'):
                logger.info(f"Encrypted key stored in S3 from enclave for user {user_id}")
                return True
            else:
                logger.error(f"S3 put failed: {response}")
                return False

        except Exception as e:
            logger.error(f"Error storing encrypted key from enclave for user {user_id}: {e}")
            return False

    def _load_encrypted_key_from_s3(self, user_id):
        """Load encrypted key from S3 via parent proxy"""
        try:
            s3_key = self._get_s3_key_for_user(user_id)

            # Request S3 get via parent
            response = self._request_via_parent('s3_get_object', {
                'bucket': S3_BUCKET,
                'key': s3_key
            })

            if not response or not response.get('success'):
                if response and response.get('error') == 'NoSuchKey':
                    logger.info(f"No existing key found in S3 for user {user_id}")
                else:
                    logger.error(f"S3 get failed: {response}")
                return None

            data = json.loads(response['body'])
            encrypted_data_key = bytes.fromhex(data['encrypted_data_key'])
            encrypted_private_key = bytes.fromhex(data['encrypted_private_key'])

            # Decrypt data key in enclave
            fernet_instance = self._decrypt_kms_data_key_in_enclave(encrypted_data_key)
            if not fernet_instance:
                logger.error(f"Failed to decrypt data key for user {user_id}")
                return None

            # Decrypt private key in enclave
            private_key = fernet_instance.decrypt(encrypted_private_key).decode('utf-8')

            # Cache both the key and fernet instance
            self.user_keys[user_id] = private_key
            self.user_fernet_keys[user_id] = fernet_instance

            logger.info(f"Successfully loaded and decrypted key for user {user_id} in enclave")
            return private_key

        except Exception as e:
            logger.error(f"Error loading encrypted key for user {user_id}: {e}")
            return None

    def generate_private_key(self, user_id):
        """Generate new private key using the exact required format"""
        private_key = "0x" + secrets.token_hex(32)
        logger.info(f"Generated new private key for user {user_id}")
        return private_key

    def get_or_create_private_key(self, user_id):
        """Get existing key or create new one - all operations in enclave"""
        try:
            # Check cache first
            if user_id in self.user_keys:
                logger.info(f"Using cached private key for user {user_id}")
                return self.user_keys[user_id]

            # Try to load from S3 and decrypt in enclave
            logger.info(f"Attempting to load existing key for user {user_id}")
            existing_key = self._load_encrypted_key_from_s3(user_id)
            if existing_key:
                return existing_key

            # Create new key
            logger.info(f"Creating new private key for user {user_id}")
            private_key = self.generate_private_key(user_id)

            # Create new data key in enclave
            fernet_instance, encrypted_data_key = self._create_kms_data_key_in_enclave()
            if not fernet_instance or not encrypted_data_key:
                logger.error(f"Failed to create data key for user {user_id}")
                return None

            # Encrypt private key in enclave
            encrypted_private_key = fernet_instance.encrypt(private_key.encode('utf-8'))

            # Store encrypted key to S3 from enclave
            if self._store_encrypted_key_from_enclave(user_id, encrypted_private_key, encrypted_data_key):
                # Cache the key and fernet instance
                self.user_keys[user_id] = private_key
                self.user_fernet_keys[user_id] = fernet_instance
                logger.info(f"New private key created and stored for user {user_id}")
                return private_key
            else:
                logger.error(f"Failed to store new key for user {user_id}")
                return None

        except Exception as e:
            logger.error(f"Error in get_or_create_private_key for user {user_id}: {e}")
            return None

    def set_private_key(self, user_id, private_key):
        """Set private key for user"""
        self.user_keys[user_id] = private_key
        logger.info(f"Private key set for user {user_id}")

    def sign_message(self, user_id, message):
        """Sign a message with user's private key"""
        try:
            if user_id not in self.user_keys:
                logger.error(f"No private key found for user {user_id}")
                return None

            # In a real implementation, you would use proper cryptographic signing
            # This is a simplified example
            private_key = self.user_keys[user_id]
            signature = f"signed_{message}_with_key_hash_{hash(private_key[:10])}"
            logger.info(f"Message signed for user {user_id}")
            return signature
        except Exception as e:
            logger.error(f"Error signing message for user {user_id}: {e}")
            return None

def handle_client_request(client_sock, secret_manager):
    """Handle client requests"""
    try:
        request = receive_request(client_sock)
        if not request:
            logger.warning("Received empty request")
            return

        logger.info(f"Received request: {request}")
        user_id = request.get('user_id', 'anonymous')

        if request.get('action') == 'get_key':
            private_key = secret_manager.get_or_create_private_key(user_id)

            if private_key:
                result = {
                    "status": "success",
                    "message": f"Private key retrieved successfully for user {user_id}",
                    "key_exists": True,
                    "user_id": user_id,
                    "timestamp": time.time()
                }
                logger.info(f"Private key retrieved successfully for user {user_id}")
            else:
                result = {
                    "status": "error",
                    "message": f"Failed to get private key for user {user_id}",
                    "key_exists": False,
                    "user_id": user_id,
                    "timestamp": time.time()
                }
                logger.error(f"Failed to get private key for user {user_id}")

        elif request.get('action') == 'sign_message':
            message = request.get('message', '')
            signature = secret_manager.sign_message(user_id, message)

            if signature:
                result = {
                    "status": "success",
                    "message": f"Message signed successfully for user {user_id}",
                    "user_id": user_id,
                    "signature": signature,
                    "timestamp": time.time()
                }
                logger.info(f"Message signed successfully for user {user_id}")
            else:
                result = {
                    "status": "error",
                    "message": f"Failed to sign message for user {user_id}",
                    "user_id": user_id,
                    "timestamp": time.time()
                }

        elif request.get('action') == 'set_key':
            user_id = request.get('user_id')
            private_key = request.get('private_key')
            if private_key and user_id:
                secret_manager.set_private_key(user_id, private_key)
                result = {
                    "status": "success",
                    "message": f"Private key set successfully for user {user_id}",
                    "key_exists": True,
                    "user_id": user_id,
                    "timestamp": time.time()
                }
                logger.info(f"Private key set successfully for user {user_id}")
            else:
                result = {
                    "status": "error",
                    "message": "No private key or user_id provided",
                    "key_exists": False,
                    "timestamp": time.time()
                }

        elif request.get('action') == 'ping':
            result = {
                "status": "success",
                "message": "pong",
                "timestamp": time.time()
            }

        else:
            result = {
                "status": "error",
                "message": "Unknown action",
                "timestamp": time.time()
            }

        send_response(client_sock, result)

    except Exception as e:
        logger.error(f"Error handling client request: {e}")
        error_response = {
            "status": "error",
            "message": str(e),
            "timestamp": time.time()
        }
        try:
            send_response(client_sock, error_response)
        except:
            pass
    finally:
        try:
            client_sock.close()
        except:
            pass

def main():
    """Main enclave application"""
    logger.info("Starting Secure Nitro Enclave application...")

    try:
        secret_manager = SecureSecretManager()
        server_sock = create_vsock_server(VSOCK_PORT)
        logger.info(f"Listening on vsock port {VSOCK_PORT}")

        while True:
            try:
                client_sock, addr = server_sock.accept()
                logger.info(f"Client connected: {addr}")

                client_thread = threading.Thread(
                    target=handle_client_request,
                    args=(client_sock, secret_manager)
                )
                client_thread.daemon = True
                client_thread.start()

            except Exception as e:
                logger.error(f"Error accepting client connection: {e}")

    except KeyboardInterrupt:
        logger.info("Shutting down enclave...")
    except Exception as e:
        logger.error(f"Fatal error: {e}")
    finally:
        try:
            server_sock.close()
        except:
            pass

if __name__ == "__main__":
    main()
