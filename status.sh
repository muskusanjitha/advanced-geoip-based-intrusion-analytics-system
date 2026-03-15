#!/bin/bash
echo "=== Honeypot Status ==="
if pgrep -f http_honeypot.py > /dev/null; then
    echo "✓ HTTP honeypot: RUNNING"
else
    echo "✗ HTTP honeypot: STOPPED"
fi

if pgrep -f ssh_honeypot.py > /dev/null; then
    echo "✓ SSH honeypot: RUNNING"
else
    echo "✗ SSH honeypot: STOPPED"
fi

echo ""
echo "=== Log Entries ==="
[ -f http_honeypot.log ] && echo "HTTP: $(wc -l < http_honeypot.log) entries" || echo "HTTP: No log"
[ -f ssh_honeypot.log ] && echo "SSH: $(wc -l < ssh_honeypot.log) entries" || echo "SSH: No log"
