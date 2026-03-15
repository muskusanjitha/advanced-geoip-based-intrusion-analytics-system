#!/usr/bin/env python3
"""
Enhanced Honeypot Analyzer with GeoIP Location Tracking
"""
import json
import os
from collections import Counter, defaultdict

# Try to import GeoIP
try:
    import geoip2.database
    GEOIP_AVAILABLE = True
    GEOIP_DB = 'geoip_data/GeoLite2-City.mmdb'
except ImportError:
    GEOIP_AVAILABLE = False
    print("⚠️  GeoIP not available. Install with: pip3 install geoip2")

# Country flag emojis
FLAG_EMOJI = {
    'US': '🇺🇸', 'CN': '🇨🇳', 'RU': '🇷🇺', 'DE': '🇩🇪', 'GB': '🇬🇧',
    'FR': '🇫🇷', 'IN': '🇮🇳', 'BR': '🇧🇷', 'KR': '🇰🇷', 'JP': '🇯🇵',
    'CA': '🇨🇦', 'IT': '🇮🇹', 'ES': '🇪🇸', 'AU': '🇦🇺', 'NL': '🇳🇱',
    'PL': '🇵🇱', 'TR': '🇹🇷', 'ID': '🇮🇩', 'MX': '🇲🇽', 'SE': '🇸🇪',
    'UA': '🇺🇦', 'VN': '🇻🇳', 'TH': '🇹🇭', 'AR': '🇦🇷', 'PK': '🇵🇰'
}

class GeoIPAnalyzer:
    def __init__(self):
        self.reader = None
        if GEOIP_AVAILABLE and os.path.exists(GEOIP_DB):
            try:
                self.reader = geoip2.database.Reader(GEOIP_DB)
                print("✓ GeoIP database loaded")
            except Exception as e:
                print(f"⚠️  Could not load GeoIP database: {e}")
    
    def get_location(self, ip):
        """Get geographic location for IP address"""
        if not self.reader or ip in ['127.0.0.1', 'localhost', '::1']:
            return {
                'country': 'Local',
                'country_code': 'LO',
                'city': 'Localhost',
                'flag': '🏠'
            }
        
        try:
            response = self.reader.city(ip)
            country_code = response.country.iso_code or 'XX'
            return {
                'country': response.country.name or 'Unknown',
                'country_code': country_code,
                'city': response.city.name or 'Unknown',
                'flag': FLAG_EMOJI.get(country_code, '🏴')
            }
        except:
            return {
                'country': 'Unknown',
                'country_code': 'XX',
                'city': 'Unknown',
                'flag': '❓'
            }
    
    def __del__(self):
        if self.reader:
            self.reader.close()

def analyze():
    print("\n" + "="*70)
    print("   ADVANCED GEOIP-BASED INTRUSION ANALYTICS REPORT")
    print("="*70 + "\n")
    
    # Initialize GeoIP
    geoip = GeoIPAnalyzer()
    
    # Analyze SSH logs
    ssh_log = "ssh_honeypot.log"
    if os.path.exists(ssh_log):
        print("🔐 SSH ATTACK ANALYSIS WITH GEOLOCATION")
        print("-"*70)
        
        clients = Counter()
        usernames = Counter()
        passwords = Counter()
        credentials = Counter()
        locations = {}
        country_attacks = Counter()
        
        with open(ssh_log) as f:
            total = 0
            for line in f:
                try:
                    data = json.loads(line)
                    total += 1
                    ip = data.get('client')
                    clients[ip] += 1
                    usernames[data.get('username')] += 1
                    passwords[data.get('password')] += 1
                    credentials[(data.get('username'), data.get('password'))] += 1
                    
                    # Get location for this IP
                    if ip not in locations:
                        locations[ip] = geoip.get_location(ip)
                        country_attacks[locations[ip]['country']] += 1
                    else:
                        country_attacks[locations[ip]['country']] += 1
                except:
                    continue
        
        print(f"Total SSH Attempts: {total}")
        print(f"Unique Attacker IPs: {len(clients)}")
        
        print("\n🌍 GEOGRAPHIC ATTACK DISTRIBUTION")
        print("-"*70)
        print("Top 15 Countries by Attack Volume:")
        for i, (country, count) in enumerate(country_attacks.most_common(15), 1):
            flag = '🌍'
            for ip, loc in locations.items():
                if loc['country'] == country:
                    flag = loc['flag']
                    break
            bar = '█' * min(40, count)
            print(f"  {i:2d}. {flag} {country:20s} │ {bar} {count}")
        
        print("\n🎯 TOP ATTACKING IPs WITH LOCATION DETAILS")
        print("-"*70)
        for i, (ip, count) in enumerate(clients.most_common(15), 1):
            loc = locations.get(ip, {'country': 'Unknown', 'city': 'Unknown', 'flag': '❓'})
            bar = '█' * min(30, count)
            print(f"  {i:2d}. {loc['flag']} {ip:18s} │ {loc['city']:15s}, {loc['country']:15s} │ {bar} {count}")
        
        print("\n👤 TOP 15 USERNAMES ATTEMPTED")
        print("-"*70)
        for i, (user, count) in enumerate(usernames.most_common(15), 1):
            print(f"  {i:2d}. {user:20s} - {count} times")
        
        print("\n🔐 TOP 20 PASSWORDS ATTEMPTED")
        print("-"*70)
        for i, (pwd, count) in enumerate(passwords.most_common(20), 1):
            display = pwd if len(pwd) < 25 else pwd[:22] + "..."
            print(f"  {i:2d}. {display:25s} - {count} times")
        
        print("\n🔑 TOP 15 CREDENTIAL COMBINATIONS")
        print("-"*70)
        for i, ((user, pwd), count) in enumerate(credentials.most_common(15), 1):
            print(f"  {i:2d}. {user:15s} : {pwd:20s} ({count}x)")
        
        # Brute force detection
        print("\n🚨 PERSISTENT ATTACKERS (10+ attempts)")
        print("-"*70)
        brute_force = [(ip, count) for ip, count in clients.items() if count >= 10]
        if brute_force:
            for ip, count in sorted(brute_force, key=lambda x: x[1], reverse=True)[:10]:
                loc = locations.get(ip, {'country': 'Unknown', 'flag': '❓'})
                print(f"    {loc['flag']} {ip:18s} - {count:3d} attempts from {loc['country']}")
        else:
            print("    No persistent attackers detected (threshold: 10+ attempts)")
        
        print()
    else:
        print(f"⚠️  No SSH logs found at {ssh_log}\n")
    
    # Analyze HTTP logs
    http_log = "http_honeypot.log"
    if os.path.exists(http_log):
        print("📊 HTTP ATTACK ANALYSIS")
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
        
        print("\nTop 10 Paths Accessed:")
        for i, (path, count) in enumerate(paths.most_common(10), 1):
            print(f"  {i:2d}. {path:40s} - {count} times")
        print()
    
    print("="*70)
    print("✓ Geographic analysis complete!\n")

if __name__ == '__main__':
    analyze()
