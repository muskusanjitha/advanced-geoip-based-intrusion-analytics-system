#!/usr/bin/env python3
"""SSH Honeypot - Captures credentials"""
import socket, threading, paramiko, logging, json, os
from datetime import datetime

SSH_PORT = 2222
LOG_FILE = 'ssh_honeypot.log'
HOST_KEY_FILE = 'honeypot_rsa.key'
os.umask(0)

logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(message)s')
logger = logging.getLogger(__name__)

# Generate or load host key
if not os.path.exists(HOST_KEY_FILE):
    host_key = paramiko.RSAKey.generate(2048)
    host_key.write_private_key_file(HOST_KEY_FILE)
else:
    host_key = paramiko.RSAKey(filename=HOST_KEY_FILE)

class SSHServer(paramiko.ServerInterface):
    def __init__(self, client_ip):
        self.client_ip = client_ip
        
    def check_auth_password(self, username, password):
        entry = {
            'time': datetime.utcnow().isoformat() + 'Z',
            'client': self.client_ip,
            'username': username,
            'password': password,
            'auth_type': 'password'
        }
        with open(LOG_FILE, 'a') as f:
            f.write(json.dumps(entry) + '\n')
        logger.info(f"SSH attempt from {self.client_ip} - {username}:{password}")
        return paramiko.AUTH_FAILED
    
    def get_allowed_auths(self, username):
        return 'password'
    
    def check_channel_request(self, kind, chanid):
        if kind == 'session':
            return paramiko.OPEN_SUCCEEDED
        return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

def handle_client(client_socket, client_addr):
    try:
        transport = paramiko.Transport(client_socket)
        transport.add_server_key(host_key)
        server = SSHServer(client_addr[0])
        try:
            transport.start_server(server=server)
        except:
            return
        channel = transport.accept(20)
        if channel:
            channel.close()
    except Exception as e:
        pass
    finally:
        try:
            transport.close()
        except:
            pass
        client_socket.close()

def main():
    server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server_socket.bind(('0.0.0.0', SSH_PORT))
    server_socket.listen(100)
    logger.info(f"SSH Honeypot listening on :{SSH_PORT}")
    
    try:
        while True:
            client_socket, client_addr = server_socket.accept()
            thread = threading.Thread(target=handle_client, args=(client_socket, client_addr))
            thread.daemon = True
            thread.start()
    except KeyboardInterrupt:
        logger.info("\nShutting down...")
    finally:
        server_socket.close()

if __name__ == '__main__':
    main()
