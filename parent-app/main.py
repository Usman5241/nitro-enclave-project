import json
import socket
import subprocess
import time
import threading
import logging
import struct
import os
from flask import Flask, request, jsonify
import boto3
from botocore.exceptions import ClientError
from config import *

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

app = Flask(__name__)

class AWSProxyService:
    """Proxy service to handle AWS requests from enclave"""

    def __init__(self):
        self.kms_client = boto3.client('kms', region_name=AWS_REGION)
        self.s3_client = boto3.client('s3', region_name=AWS_REGION)
        self.proxy_running = False
        self.proxy_thread = None

    def start_proxy(self):
        """Start the AWS proxy service"""
        if self.proxy_running:
            return

        self.proxy_thread = threading.Thread(target=self._run_proxy_server)
        self.proxy_thread.daemon = True
        self.proxy_thread.start()
        self.proxy_running = True
        logger.info("AWS Proxy service started")

    def _run_proxy_server(self):
        """Run the proxy server for enclave requests"""
        try:
            # Create VSOCK server for enclave communication
            sock = socket.socket(socket.AF_VSOCK, socket.SOCK_STREAM)
            sock.bind((socket.VMADDR_CID_ANY, VSOCK_PROXY_PORT))
            sock.listen(5)
            logger.info(f"Proxy server listening on VSOCK port {VSOCK_PROXY_PORT}")

            while self.proxy_running:
                try:
                    client_sock, addr = sock.accept()
                    logger.info(f"Proxy client connected: {addr}")

                    # Handle proxy request in separate thread
                    proxy_thread = threading.Thread(
                        target=self._handle_proxy_request,
                        args=(client_sock,)
                    )
                    proxy_thread.daemon = True
                    proxy_thread.start()

                except Exception as e:
                    if self.proxy_running:
                        logger.error(f"Error accepting proxy connection: {e}")

        except Exception as e:
            logger.error(f"Error starting proxy server: {e}")
        finally:
            try:
                sock.close()
            except:
                pass

    def _handle_proxy_request(self, client_sock):
        """Handle individual proxy requests from enclave"""
        try:
            # Receive request
            length_data = client_sock.recv(4)
            if not length_data:
                return

            request_length = struct.unpack('!I', length_data)[0]

            request_data = b''
            while len(request_data) < request_length:
                chunk = client_sock.recv(request_length - len(request_data))
                if not chunk:
                    break
                request_data += chunk

            if len(request_data) != request_length:
                return

            request = json.loads(request_data.decode('utf-8'))
            logger.info(f"Received proxy request: {request['action']}")

            # Handle different AWS operations
            response = self._process_aws_request(request)

            # Send response
            response_data = json.dumps(response).encode('utf-8')
            client_sock.send(struct.pack('!I', len(response_data)))
            client_sock.send(response_data)

        except Exception as e:
            logger.error(f"Error handling proxy request: {e}")
            error_response = {
                'success': False,
                'error': str(e)
            }
            try:
                response_data = json.dumps(error_response).encode('utf-8')
                client_sock.send(struct.pack('!I', len(response_data)))
                client_sock.send(response_data)
            except:
                pass
        finally:
            try:
                client_sock.close()
            except:
                pass

    def _process_aws_request(self, request):
        """Process AWS requests from enclave"""
        try:
            action = request.get('action')
            data = request.get('data', {})

            if action == 'kms_decrypt':
                return self._handle_kms_decrypt(data)
            elif action == 'kms_generate_data_key':
                return self._handle_kms_generate_data_key(data)
            elif action == 's3_get_object':
                return self._handle_s3_get_object(data)
            elif action == 's3_put_object':
                return self._handle_s3_put_object(data)
            else:
                return {
                    'success': False,
                    'error': f'Unknown action: {action}'
                }

        except Exception as e:
            logger.error(f"Error processing AWS request: {e}")
            return {
                'success': False,
                'error': str(e)
            }

    def _handle_kms_decrypt(self, data):
        """Handle KMS decrypt request"""
        try:
            ciphertext_blob = bytes.fromhex(data['ciphertext_blob'])

            response = self.kms_client.decrypt(
                CiphertextBlob=ciphertext_blob
            )

            return {
                'success': True,
                'plaintext': response['Plaintext'].hex()
            }

        except Exception as e:
            logger.error(f"KMS decrypt error: {e}")
            return {
                'success': False,
                'error': str(e)
            }

    def _handle_kms_generate_data_key(self, data):
        """Handle KMS generate data key request"""
        try:
            key_id = data['key_id']
            key_spec = data['key_spec']

            response = self.kms_client.generate_data_key(
                KeyId=key_id,
                KeySpec=key_spec
            )

            return {
                'success': True,
                'plaintext': response['Plaintext'].hex(),
                'ciphertext_blob': response['CiphertextBlob'].hex()
            }

        except Exception as e:
            logger.error(f"KMS generate data key error: {e}")
            return {
                'success': False,
                'error': str(e)
            }

    def _handle_s3_get_object(self, data):
        """Handle S3 get object request"""
        try:
            bucket = data['bucket']
            key = data['key']

            response = self.s3_client.get_object(
                Bucket=bucket,
                Key=key
            )

            body = response['Body'].read().decode('utf-8')

            return {
                'success': True,
                'body': body
            }

        except self.s3_client.exceptions.NoSuchKey:
            return {
                'success': False,
                'error': 'NoSuchKey'
            }
        except Exception as e:
            logger.error(f"S3 get object error: {e}")
            return {
                'success': False,
                'error': str(e)
            }

    def _handle_s3_put_object(self, data):
        """Handle S3 put object request"""
        try:
            bucket = data['bucket']
            key = data['key']
            body = data['body']

            self.s3_client.put_object(
                Bucket=bucket,
                Key=key,
                Body=body,
                ServerSideEncryption='AES256'
            )

            return {
                'success': True
            }

        except Exception as e:
            logger.error(f"S3 put object error: {e}")
            return {
                'success': False,
                'error': str(e)
            }

class EnclaveManager:
    def __init__(self):
        self.enclave_id = None
        self.enclave_running = False
        self.last_request_time = 0
        self.shutdown_timer = None
        self.enclave_built = False
        self.build_lock = threading.Lock()
        self.auto_shutdown_enabled = False  # DISABLED by default

        # Initialize AWS proxy
        self.aws_proxy = AWSProxyService()
        self.aws_proxy.start_proxy()

        # Check if EIF file already exists from previous build
        if os.path.exists("enclave.eif"):
            logger.info("Found existing enclave.eif file - will reuse for faster startup")
            self.enclave_built = True

    def build_enclave_once(self):
        """Build enclave only once and reuse the EIF file"""
        with self.build_lock:
            if self.enclave_built:
                logger.info("✅ Enclave already built, reusing existing EIF file...")
                return True

            try:
                logger.info("🔨 Building enclave for the first time (this may take a moment)...")
                result = subprocess.run([
                    "nitro-cli", "build-enclave",
                    "--docker-uri", "enclave-app:latest",
                    "--output-file", "enclave.eif"
                ], capture_output=True, text=True)

                if result.returncode != 0:
                    logger.error(f"❌ Build failed: {result.stderr}")
                    return False

                self.enclave_built = True
                logger.info("✅ Enclave built successfully! EIF file saved for future reuse")
                return True

            except Exception as e:
                logger.error(f"❌ Error building enclave: {e}")
                return False

    def start_enclave(self):
        """Start the enclave using existing EIF file"""
        try:
            # Ensure enclave is built first
            if not self.build_enclave_once():
                return False

            # Check if enclave is already running and healthy
            if self.enclave_running and self.is_enclave_healthy():
                logger.info("✅ Enclave is already running and healthy, no restart needed")
                return True

            # Stop existing enclave if running but unhealthy
            if self.enclave_running:
                logger.info("🔄 Stopping existing enclave before starting new one...")
                self.stop_enclave()
                time.sleep(2)

            logger.info("🚀 Starting Nitro Enclave from existing EIF file...")
            result = subprocess.run([
                "nitro-cli", "run-enclave",
                "--cpu-count", "2",
                "--memory", "2048",
                "--enclave-cid", str(ENCLAVE_CID),
                "--eif-path", "enclave.eif",
                "--debug-mode"  # Enable for debugging - remove in production
            ], capture_output=True, text=True)

            if result.returncode != 0:
                logger.error(f"❌ Enclave start failed: {result.stderr}")
                return False

            output = json.loads(result.stdout)
            self.enclave_id = output['EnclaveID']
            self.enclave_running = True
            logger.info(f"✅ Enclave started successfully with ID: {self.enclave_id}")
            logger.info("📝 Enclave will remain running until manually stopped")

            # Give enclave time to initialize
            time.sleep(5)
            return True

        except Exception as e:
            logger.error(f"❌ Error starting enclave: {e}")
            return False

    def stop_enclave(self):
        """Stop the enclave"""
        if self.enclave_id:
            try:
                logger.info(f"🛑 Stopping enclave {self.enclave_id}...")
                subprocess.run([
                    "nitro-cli", "terminate-enclave",
                    "--enclave-id", self.enclave_id
                ], check=True)
                logger.info(f"✅ Enclave {self.enclave_id} terminated successfully")
                self.enclave_running = False
                self.enclave_id = None
            except Exception as e:
                logger.error(f"❌ Error stopping enclave: {e}")

    def send_to_enclave(self, data):
        """Send request to enclave and get response"""
        try:
            logger.info(f"📤 Sending request to enclave: {data}")

            sock = socket.socket(socket.AF_VSOCK, socket.SOCK_STREAM)
            sock.settimeout(30)
            sock.connect((ENCLAVE_CID, ENCLAVE_PORT))

            # Send request
            message = json.dumps(data).encode('utf-8')
            sock.send(struct.pack('!I', len(message)))
            sock.send(message)

            # Receive response
            length_data = sock.recv(4)
            if not length_data:
                logger.error("❌ No response length received from enclave")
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
                response = json.loads(response_data.decode('utf-8'))
                logger.info(f"📥 Received response from enclave: {response}")
                return response
            else:
                logger.error("❌ Incomplete response received from enclave")
                return None

        except Exception as e:
            logger.error(f"❌ Error communicating with enclave: {e}")
            return None

    def is_enclave_healthy(self):
        """Check if enclave is healthy by sending a ping"""
        try:
            response = self.send_to_enclave({
                "action": "ping",
                "timestamp": time.time()
            })
            is_healthy = response is not None and response.get("status") == "success"
            if is_healthy:
                logger.debug("✅ Enclave health check passed")
            else:
                logger.warning("⚠️ Enclave health check failed")
            return is_healthy
        except Exception as e:
            logger.warning(f"⚠️ Enclave health check error: {e}")
            return False

    def ensure_enclave_running(self):
        """Ensure enclave is running and healthy"""
        if not self.enclave_running:
            logger.info("🔄 Enclave not running, starting...")
            return self.start_enclave()

        # Check if enclave is healthy
        if not self.is_enclave_healthy():
            logger.warning("⚠️ Enclave unhealthy, restarting...")
            return self.start_enclave()

        logger.debug("✅ Enclave is running and healthy")
        return True

    def enable_auto_shutdown(self, timeout_seconds=300):
        """Enable auto-shutdown after inactivity (optional)"""
        self.auto_shutdown_enabled = True
        self.enclave_timeout = timeout_seconds
        logger.info(f"⏰ Auto-shutdown enabled: {timeout_seconds} seconds of inactivity")

    def disable_auto_shutdown(self):
        """Disable auto-shutdown (enclave stays running)"""
        self.auto_shutdown_enabled = False
        if self.shutdown_timer:
            self.shutdown_timer.cancel()
            self.shutdown_timer = None
        logger.info("🔒 Auto-shutdown disabled: enclave will remain running")

    def schedule_shutdown(self):
        """Schedule enclave shutdown after timeout (only if enabled)"""
        if not self.auto_shutdown_enabled:
            logger.debug("⏸️ Auto-shutdown disabled, skipping shutdown timer")
            return

        if self.shutdown_timer:
            self.shutdown_timer.cancel()

        def shutdown_after_timeout():
            current_time = time.time()
            if current_time - self.last_request_time >= self.enclave_timeout:
                logger.info("⏰ Shutting down enclave due to inactivity...")
                self.stop_enclave()

        self.shutdown_timer = threading.Timer(self.enclave_timeout, shutdown_after_timeout)
        self.shutdown_timer.start()
        logger.info(f"⏰ Scheduled shutdown check in {self.enclave_timeout} seconds")

    def update_activity(self):
        """Update last activity time"""
        self.last_request_time = time.time()
        if self.auto_shutdown_enabled:
            self.schedule_shutdown()

    def force_rebuild(self):
        """Force rebuild of enclave (for development)"""
        try:
            # Stop enclave first
            if self.enclave_running:
                self.stop_enclave()
                time.sleep(2)

            # Remove EIF file
            if os.path.exists("enclave.eif"):
                os.remove("enclave.eif")
                logger.info("🗑️ Removed existing enclave.eif file")
            
            self.enclave_built = False
            logger.info("🔄 Forced rebuild - next start will rebuild enclave")
            return True
        except Exception as e:
            logger.error(f"❌ Error during force rebuild: {e}")
            return False

    def get_enclave_info(self):
        """Get detailed enclave information"""
        return {
            "enclave_id": self.enclave_id,
            "enclave_running": self.enclave_running,
            "enclave_built": self.enclave_built,
            "eif_file_exists": os.path.exists("enclave.eif"),
            "auto_shutdown_enabled": self.auto_shutdown_enabled,
            "last_request_time": self.last_request_time,
            "enclave_healthy": self.is_enclave_healthy() if self.enclave_running else False
        }

# Global enclave manager
enclave_manager = EnclaveManager()

@app.route('/process', methods=['POST'])
def process_request():
    """Process user requests through enclave"""
    try:
        data = request.get_json()
        if not data:
            return jsonify({"error": "No data provided"}), 400

        user_id = data.get('user_id', 'anonymous')
        logger.info(f"📋 Received request for user {user_id}: {data}")

        # Ensure enclave is running
        if not enclave_manager.ensure_enclave_running():
            return jsonify({"error": "Failed to start enclave"}), 500

        # Send request to enclave
        enclave_request = {
            "action": "get_key",
            "user_id": user_id,
            "message": data.get("message", "")
        }

        response = enclave_manager.send_to_enclave(enclave_request)

        if not response:
            return jsonify({"error": "Failed to communicate with enclave"}), 500

        # Update activity (but no auto-shutdown unless enabled)
        enclave_manager.update_activity()

        # Never expose private keys to parent app
        if 'private_key' in response:
            del response['private_key']

        logger.info(f"✅ Request processed successfully for user {user_id}")
        return jsonify(response)

    except Exception as e:
        logger.error(f"❌ Error processing request: {e}")
        return jsonify({"error": str(e)}), 500

@app.route('/sign', methods=['POST'])
def sign_message():
    """Sign a message using user's private key in enclave"""
    try:
        data = request.get_json()
        if not data:
            return jsonify({"error": "No data provided"}), 400

        user_id = data.get('user_id')
        message = data.get('message')

        if not user_id or not message:
            return jsonify({"error": "user_id and message are required"}), 400

        logger.info(f"✍️ Sign request for user {user_id}")

        # Ensure enclave is running
        if not enclave_manager.ensure_enclave_running():
            return jsonify({"error": "Failed to start enclave"}), 500

        # Send sign request to enclave
        enclave_request = {
            "action": "sign_message",
            "user_id": user_id,
            "message": message
        }

        response = enclave_manager.send_to_enclave(enclave_request)

        if not response:
            return jsonify({"error": "Failed to communicate with enclave"}), 500

        enclave_manager.update_activity()
        logger.info(f"✅ Message signed successfully for user {user_id}")
        return jsonify(response)

    except Exception as e:
        logger.error(f"❌ Error processing sign request: {e}")
        return jsonify({"error": str(e)}), 500

@app.route('/status', methods=['GET'])
def get_status():
    """Get detailed enclave status"""
    info = enclave_manager.get_enclave_info()
    info.update({
        "aws_proxy_running": enclave_manager.aws_proxy.proxy_running,
        "uptime_seconds": time.time() - enclave_manager.last_request_time if enclave_manager.last_request_time > 0 else 0
    })
    return jsonify(info)

@app.route('/start', methods=['POST'])
def start_enclave():
    """Manually start enclave"""
    logger.info("🚀 Manual enclave start requested")
    if enclave_manager.start_enclave():
        return jsonify({
            "message": "Enclave started successfully",
            "enclave_id": enclave_manager.enclave_id
        })
    else:
        return jsonify({"error": "Failed to start enclave"}), 500

@app.route('/stop', methods=['POST'])
def stop_enclave():
    """Manually stop enclave"""
    logger.info("🛑 Manual enclave stop requested")
    enclave_manager.stop_enclave()
    return jsonify({"message": "Enclave stopped"})

@app.route('/restart', methods=['POST'])
def restart_enclave():
    """Restart enclave"""
    logger.info("🔄 Manual enclave restart requested")
    enclave_manager.stop_enclave()
    time.sleep(2)
    if enclave_manager.start_enclave():
        return jsonify({
            "message": "Enclave restarted successfully", 
            "enclave_id": enclave_manager.enclave_id
        })
    else:
        return jsonify({"error": "Failed to restart enclave"}), 500

@app.route('/rebuild', methods=['POST'])
def rebuild_enclave():
    """Force rebuild enclave (for development)"""
    logger.info("🔨 Manual enclave rebuild requested")
    if enclave_manager.force_rebuild():
        return jsonify({"message": "Enclave will be rebuilt on next start"})
    else:
        return jsonify({"error": "Failed to force rebuild"}), 500

@app.route('/auto-shutdown', methods=['POST'])
def toggle_auto_shutdown():
    """Enable/disable auto-shutdown"""
    data = request.get_json() or {}
    enabled = data.get('enabled', False)
    timeout = data.get('timeout', 300)
    
    if enabled:
        enclave_manager.enable_auto_shutdown(timeout)
        return jsonify({
            "message": f"Auto-shutdown enabled with {timeout} seconds timeout",
            "enabled": True,
            "timeout": timeout
        })
    else:
        enclave_manager.disable_auto_shutdown()
        return jsonify({
            "message": "Auto-shutdown disabled",
            "enabled": False
        })

@app.route('/health', methods=['GET'])
def health_check():
    """Health check endpoint"""
    return jsonify({
        "status": "healthy",
        "timestamp": time.time(),
        "enclave_running": enclave_manager.enclave_running,
        "enclave_healthy": enclave_manager.is_enclave_healthy() if enclave_manager.enclave_running else False,
        "aws_proxy_running": enclave_manager.aws_proxy.proxy_running
    })

# Graceful shutdown
import signal
import sys

def signal_handler(sig, frame):
    logger.info("Received shutdown signal...")
    enclave_manager.stop_enclave()
    sys.exit(0)

signal.signal(signal.SIGINT, signal_handler)
signal.signal(signal.SIGTERM, signal_handler)

if __name__ == '__main__':
    logger.info("Starting Parent Application...")
    app.run(host=SERVER_HOST, port=SERVER_PORT, debug=False)
