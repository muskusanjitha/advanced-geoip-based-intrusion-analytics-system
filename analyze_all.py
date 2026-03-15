#!/usr/bin/env python3
"""Unified honeypot analyzer"""
import json, os
from collections import Counter
from datetime import datetime

def analyze():
    print("\n" + "="*70)
    print("           HONEYPOT ANALYSIS REPORT")
    print("="*70 + "\n")
    
    # Analyze HTTP logs
    http_log = "http_honeypot.log"
    if os.path.exists(http_log):
        print("📊 HTTP HONEYPOT ANALYSIS")
        print("-"*70)
        
        clients = Counter()
        paths = Counter()
        methods = Counter()
        
        with open(http_log) as f:
            total = 0
            for line in f:
                try:
                    data = json.loads(line)
                    total += 1
                    clients[data.get('client')] += 1
                    paths[data.get('path')] += 1
                    methods[data.get('method')] += 1
                except:
                    continue
        
        print(f"Total HTTP Requests: {total}")
        print(f"Unique IPs: {len(clients)}")
        
        print("\nTop 10 Requesting IPs:")
        for i, (ip, count) in enumerate(clients.most_common(10), 1):
            print(f"  {i:2d}. {ip:20s} - {count} requests")
        
        print("\nTop 10 Paths Accessed:")
        for i, (path, count) in enumerate(paths.most_common(10), 1):
            print(f"  {i:2d}. {path:30s} - {count} times")
        
        print("\nHTTP Methods:")
        for method, count in methods.items():
            print(f"  {method}: {count}")
        print()
    
    # Analyze SSH logs
    ssh_log = "ssh_honeypot.log"
    if os.path.exists(ssh_log):
        print("🔐 SSH HONEYPOT ANALYSIS")
        print("-"*70)
        
        clients = Counter()
        usernames = Counter()
        passwords = Counter()
        credentials = Counter()
        
        with open(ssh_log) as f:
            total = 0
            for line in f:
                try:
                    data = json.loads(line)
                    total += 1
                    clients[data.get('client')] += 1
                    usernames[data.get('username')] += 1
                    passwords[data.get('password')] += 1
                    credentials[(data.get('username'), data.get('password'))] += 1
                except:
                    continue
        
        print(f"Total SSH Attempts: {total}")
        print(f"Unique Attacker IPs: {len(clients)}")
        
        print("\nTop 10 Attacking IPs:")
        for i, (ip, count) in enumerate(clients.most_common(10), 1):
            bar = '█' * min(30, count)
            print(f"  {i:2d}. {ip:20s} │ {bar} {count}")
        
        print("\nTop 15 Usernames Attempted:")
        for i, (user, count) in enumerate(usernames.most_common(15), 1):
            print(f"  {i:2d}. {user:20s} - {count} times")
        
        print("\nTop 20 Passwords Attempted:")
        for i, (pwd, count) in enumerate(passwords.most_common(20), 1):
            display = pwd if len(pwd) < 25 else pwd[:22] + "..."
            print(f"  {i:2d}. {display:25s} - {count} times")
        
        print("\nTop 15 Credential Combinations:")
        for i, ((user, pwd), count) in enumerate(credentials.most_common(15), 1):
            print(f"  {i:2d}. {user:15s} : {pwd:20s} ({count}x)")
        print()
    
    print("="*70)
    print("Analysis complete!\n")

if __name__ == '__main__':
    analyze()
