#!/bin/bash
echo "Stopping honeypots..."
pkill -f http_honeypot.py && echo "✓ HTTP stopped" || echo "HTTP not running"
pkill -f ssh_honeypot.py && echo "✓ SSH stopped" || echo "SSH not running"
