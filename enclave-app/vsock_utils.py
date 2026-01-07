import socket
import json
import struct

def create_vsock_server(port):
    """Create a VSOCK server socket"""
    sock = socket.socket(socket.AF_VSOCK, socket.SOCK_STREAM)
    sock.bind((socket.VMADDR_CID_ANY, port))
    sock.listen(5)
    return sock

def send_response(client_sock, data):
    """Send JSON response over VSOCK"""
    response = json.dumps(data).encode('utf-8')
    client_sock.send(struct.pack('!I', len(response)))
    client_sock.send(response)

def receive_request(client_sock):
    """Receive JSON request over VSOCK"""
    try:
        # Receive length header
        length_data = client_sock.recv(4)
        if not length_data:
            return None
        request_length = struct.unpack('!I', length_data)[0]

        # Receive the actual request data
        request_data = b''
        while len(request_data) < request_length:
            chunk = client_sock.recv(request_length - len(request_data))
            if not chunk:
                break
            request_data += chunk

        if len(request_data) != request_length:
            return None

        return json.loads(request_data.decode('utf-8'))
    except Exception as e:
        print(f"Error receiving request: {e}")
        return None
