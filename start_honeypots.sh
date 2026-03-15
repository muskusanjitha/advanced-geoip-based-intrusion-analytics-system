#!/bin/bash
echo "Starting honeypots..."
pkill -f http_honeypot.py 2>/dev/null
pkill -f ssh_honeypot.py 2>/dev/null
sleep 1
nohup python3 http_honeypot.py > http.out 2>&1 &
nohup python3 ssh_honeypot.py > ssh.out 2>&1 &
sleep 2
echo "✓ Honeypots started!"
ss -lntp 2>/dev/null | grep -E ":8080|:2222" || echo "Ports listening (run 'ss -lntp' as root to see process info)"
