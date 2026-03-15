#!/usr/bin/env python3
"""
Advanced GeoIP-Based Intrusion Analytics and Visualization Dashboard
Real-time visual analytics for attack data
"""
from flask import Flask, render_template, jsonify
import json
import os
from collections import Counter, defaultdict
from datetime import datetime, timedelta

# Try to import GeoIP
try:
    import geoip2.database
    GEOIP_AVAILABLE = True
    GEOIP_DB = 'geoip_data/GeoLite2-City.mmdb'
except ImportError:
    GEOIP_AVAILABLE = False

app = Flask(__name__)

FLAG_EMOJI = {
    'US': '🇺🇸', 'CN': '🇨🇳', 'RU': '🇷🇺', 'DE': '🇩🇪', 'GB': '🇬🇧',
    'FR': '🇫🇷', 'IN': '🇮🇳', 'BR': '🇧🇷', 'KR': '🇰🇷', 'JP': '🇯🇵',
    'CA': '🇨🇦', 'IT': '🇮🇹', 'ES': '🇪🇸', 'AU': '🇦🇺', 'NL': '🇳🇱',
    'PL': '🇵🇱', 'TR': '🇹🇷', 'ID': '🇮🇩', 'MX': '🇲🇽', 'SE': '🇸🇪'
}

class DataProcessor:
    def __init__(self):
        self.geoip_reader = None
        if GEOIP_AVAILABLE and os.path.exists(GEOIP_DB):
            try:
                self.geoip_reader = geoip2.database.Reader(GEOIP_DB)
            except:
                pass
    
    def get_location(self, ip):
        if not self.geoip_reader or ip in ['127.0.0.1', 'localhost', '::1']:
            return {
                'country': 'Local',
                'country_code': 'LO',
                'city': 'Localhost',
                'lat': 0,
                'lon': 0,
                'flag': '🏠'
            }
        
        try:
            response = self.geoip_reader.city(ip)
            country_code = response.country.iso_code or 'XX'
            return {
                'country': response.country.name or 'Unknown',
                'country_code': country_code,
                'city': response.city.name or 'Unknown',
                'lat': response.location.latitude or 0,
                'lon': response.location.longitude or 0,
                'flag': FLAG_EMOJI.get(country_code, '🌍')
            }
        except:
            return {
                'country': 'Unknown',
                'country_code': 'XX',
                'city': 'Unknown',
                'lat': 0,
                'lon': 0,
                'flag': '❓'
            }
    
    def process_data(self):
        ssh_log = "ssh_honeypot.log"
        http_log = "http_honeypot.log"
        
        # SSH data
        ssh_attacks = []
        ssh_ips = Counter()
        ssh_countries = Counter()
        ssh_usernames = Counter()
        ssh_passwords = Counter()
        ssh_locations = {}
        ssh_timeline = defaultdict(int)
        
        if os.path.exists(ssh_log):
            with open(ssh_log) as f:
                for line in f:
                    try:
                        data = json.loads(line)
                        ip = data.get('client')
                        ssh_attacks.append(data)
                        ssh_ips[ip] += 1
                        ssh_usernames[data.get('username')] += 1
                        ssh_passwords[data.get('password')] += 1
                        
                        if ip not in ssh_locations:
                            ssh_locations[ip] = self.get_location(ip)
                        
                        ssh_countries[ssh_locations[ip]['country']] += 1
                        
                        # Timeline
                        timestamp = data.get('time', '')
                        hour = timestamp[:13] if len(timestamp) >= 13 else 'Unknown'
                        ssh_timeline[hour] += 1
                    except:
                        continue
        
        # HTTP data
        http_requests = []
        http_ips = Counter()
        http_paths = Counter()
        http_locations = {}
        
        if os.path.exists(http_log):
            with open(http_log) as f:
                for line in f:
                    try:
                        data = json.loads(line)
                        ip = data.get('client')
                        http_requests.append(data)
                        http_ips[ip] += 1
                        http_paths[data.get('path')] += 1
                        
                        if ip not in http_locations:
                            http_locations[ip] = self.get_location(ip)
                    except:
                        continue
        
        # Combine data for map
        all_locations = []
        for ip, loc in ssh_locations.items():
            if loc['lat'] != 0 or loc['lon'] != 0:
                all_locations.append({
                    'ip': ip,
                    'lat': loc['lat'],
                    'lon': loc['lon'],
                    'country': loc['country'],
                    'city': loc['city'],
                    'flag': loc['flag'],
                    'count': ssh_ips[ip],
                    'type': 'SSH'
                })
        
        for ip, loc in http_locations.items():
            if loc['lat'] != 0 or loc['lon'] != 0:
                all_locations.append({
                    'ip': ip,
                    'lat': loc['lat'],
                    'lon': loc['lon'],
                    'country': loc['country'],
                    'city': loc['city'],
                    'flag': loc['flag'],
                    'count': http_ips[ip],
                    'type': 'HTTP'
                })
        
        return {
            'total_ssh': len(ssh_attacks),
            'total_http': len(http_requests),
            'unique_ssh_ips': len(ssh_ips),
            'unique_http_ips': len(http_ips),
            'top_ssh_ips': [{'ip': ip, 'count': count, 'location': ssh_locations.get(ip, {})} 
                           for ip, count in ssh_ips.most_common(10)],
            'top_http_ips': [{'ip': ip, 'count': count, 'location': http_locations.get(ip, {})} 
                            for ip, count in http_ips.most_common(10)],
            'top_countries': [{'country': c, 'count': cnt} for c, cnt in ssh_countries.most_common(10)],
            'top_usernames': [{'username': u, 'count': c} for u, c in ssh_usernames.most_common(10)],
            'top_passwords': [{'password': p, 'count': c} for p, c in ssh_passwords.most_common(10)],
            'top_paths': [{'path': p, 'count': c} for p, c in http_paths.most_common(10)],
            'map_locations': all_locations,
            'timeline': dict(sorted(ssh_timeline.items())),
            'recent_attacks': ssh_attacks[-20:] if ssh_attacks else []
        }

processor = DataProcessor()

@app.route('/')
def index():
    return render_template('dashboard.html')

@app.route('/api/data')
def get_data():
    return jsonify(processor.process_data())

HTML_TEMPLATE = '''<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Advanced GeoIP-Based Intrusion Analytics</title>
    <script src="https://cdn.jsdelivr.net/npm/chart.js"></script>
    <link rel="stylesheet" href="https://unpkg.com/leaflet@1.9.4/dist/leaflet.css" />
    <script src="https://unpkg.com/leaflet@1.9.4/dist/leaflet.js"></script>
    <style>
        * {
            margin: 0;
            padding: 0;
            box-sizing: border-box;
        }
        
        body {
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
            background: linear-gradient(135deg, #1e3c72 0%, #2a5298 100%);
            color: #fff;
            padding: 20px;
        }
        
        .header {
            text-align: center;
            margin-bottom: 30px;
        }
        
        .header h1 {
            font-size: 2.5em;
            margin-bottom: 10px;
            text-shadow: 2px 2px 4px rgba(0,0,0,0.3);
        }
        
        .header p {
            font-size: 1.2em;
            opacity: 0.9;
        }
        
        .stats-grid {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(250px, 1fr));
            gap: 20px;
            margin-bottom: 30px;
        }
        
        .stat-card {
            background: rgba(255, 255, 255, 0.1);
            backdrop-filter: blur(10px);
            padding: 25px;
            border-radius: 15px;
            border: 1px solid rgba(255, 255, 255, 0.2);
            text-align: center;
        }
        
        .stat-value {
            font-size: 3em;
            font-weight: bold;
            color: #4CAF50;
        }
        
        .stat-label {
            font-size: 1em;
            margin-top: 10px;
            opacity: 0.8;
        }
        
        .dashboard-grid {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(500px, 1fr));
            gap: 20px;
            margin-bottom: 20px;
        }
        
        .chart-container {
            background: rgba(255, 255, 255, 0.95);
            padding: 20px;
            border-radius: 15px;
            box-shadow: 0 10px 30px rgba(0,0,0,0.3);
        }
        
        .chart-container h2 {
            color: #1e3c72;
            margin-bottom: 15px;
            font-size: 1.3em;
        }
        
        #map {
            height: 500px;
            border-radius: 15px;
            margin-bottom: 20px;
        }
        
        .data-table {
            background: rgba(255, 255, 255, 0.95);
            padding: 20px;
            border-radius: 15px;
            margin-bottom: 20px;
        }
        
        .data-table h2 {
            color: #1e3c72;
            margin-bottom: 15px;
        }
        
        table {
            width: 100%;
            border-collapse: collapse;
        }
        
        th {
            background: #1e3c72;
            color: white;
            padding: 12px;
            text-align: left;
        }
        
        td {
            padding: 10px;
            border-bottom: 1px solid #ddd;
            color: #333;
        }
        
        tr:hover {
            background: #f5f5f5;
        }
        
        .update-time {
            text-align: center;
            margin-top: 20px;
            opacity: 0.7;
        }
        
        .loading {
            text-align: center;
            padding: 50px;
            font-size: 1.5em;
        }
        
        canvas {
            max-height: 300px;
        }
    </style>
</head>
<body>
    <div class="header">
        <h1>🌍 Advanced GeoIP-Based Intrusion Analytics</h1>
        <p>Real-Time Visualization & Geographic Intelligence</p>
    </div>
    
    <div id="loading" class="loading">Loading data...</div>
    
    <div id="dashboard" style="display: none;">
        <div class="stats-grid">
            <div class="stat-card">
                <div class="stat-value" id="total-ssh">0</div>
                <div class="stat-label">SSH Attacks</div>
            </div>
            <div class="stat-card">
                <div class="stat-value" id="total-http">0</div>
                <div class="stat-label">HTTP Requests</div>
            </div>
            <div class="stat-card">
                <div class="stat-value" id="unique-ips">0</div>
                <div class="stat-label">Unique IPs</div>
            </div>
            <div class="stat-card">
                <div class="stat-value" id="countries">0</div>
                <div class="stat-label">Countries</div>
            </div>
        </div>
        
        <div class="chart-container">
            <h2>🗺️ Global Attack Source Map</h2>
            <div id="map"></div>
        </div>
        
        <div class="dashboard-grid">
            <div class="chart-container">
                <h2>📊 Top Attacking Countries</h2>
                <canvas id="countryChart"></canvas>
            </div>
            <div class="chart-container">
                <h2>📈 Attack Timeline</h2>
                <canvas id="timelineChart"></canvas>
            </div>
        </div>
        
        <div class="dashboard-grid">
            <div class="chart-container">
                <h2>👤 Top Usernames</h2>
                <canvas id="usernameChart"></canvas>
            </div>
            <div class="chart-container">
                <h2>🔐 Top Passwords</h2>
                <canvas id="passwordChart"></canvas>
            </div>
        </div>
        
        <div class="data-table">
            <h2>🌍 Top Attack Sources (with Location)</h2>
            <table id="ip-table">
                <thead>
                    <tr>
                        <th>#</th>
                        <th>Flag</th>
                        <th>IP Address</th>
                        <th>Location</th>
                        <th>Attempts</th>
                    </tr>
                </thead>
                <tbody></tbody>
            </table>
        </div>
        
        <div class="data-table">
            <h2>🕐 Recent Attacks</h2>
            <table id="recent-table">
                <thead>
                    <tr>
                        <th>Time</th>
                        <th>IP</th>
                        <th>Username</th>
                        <th>Password</th>
                    </tr>
                </thead>
                <tbody></tbody>
            </table>
        </div>
        
        <div class="update-time">
            Last updated: <span id="update-time">--</span>
        </div>
    </div>
    
    <script>
        let map = null;
        let charts = {};
        
        function initMap() {
            map = L.map('map').setView([20, 0], 2);
            L.tileLayer('https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png', {
                attribution: '© OpenStreetMap contributors'
            }).addTo(map);
        }
        
        function updateDashboard() {
            fetch('/api/data')
                .then(response => response.json())
                .then(data => {
                    document.getElementById('loading').style.display = 'none';
                    document.getElementById('dashboard').style.display = 'block';
                    
                    // Update stats
                    document.getElementById('total-ssh').textContent = data.total_ssh;
                    document.getElementById('total-http').textContent = data.total_http;
                    document.getElementById('unique-ips').textContent = data.unique_ssh_ips + data.unique_http_ips;
                    document.getElementById('countries').textContent = data.top_countries.length;
                    document.getElementById('update-time').textContent = new Date().toLocaleString();
                    
                    // Update map
                    updateMap(data.map_locations);
                    
                    // Update charts
                    updateCharts(data);
                    
                    // Update tables
                    updateTables(data);
                })
                .catch(error => {
                    console.error('Error:', error);
                    document.getElementById('loading').textContent = 'Error loading data. Make sure honeypots have captured some data.';
                });
        }
        
        function updateMap(locations) {
            if (!map) initMap();
            
            // Clear existing markers
            map.eachLayer(layer => {
                if (layer instanceof L.CircleMarker) {
                    map.removeLayer(layer);
                }
            });
            
            // Add new markers
            locations.forEach(loc => {
                const color = loc.type === 'SSH' ? '#ff0000' : '#0000ff';
                L.circleMarker([loc.lat, loc.lon], {
                    radius: Math.min(15, 5 + loc.count),
                    fillColor: color,
                    color: '#000',
                    weight: 1,
                    opacity: 1,
                    fillOpacity: 0.6
                }).addTo(map).bindPopup(
                    `<b>${loc.type} Attack</b><br>` +
                    `${loc.flag} ${loc.country}, ${loc.city}<br>` +
                    `IP: ${loc.ip}<br>` +
                    `Attempts: ${loc.count}`
                );
            });
        }
        
        function updateCharts(data) {
            // Country Chart
            if (charts.country) charts.country.destroy();
            charts.country = new Chart(document.getElementById('countryChart'), {
                type: 'bar',
                data: {
                    labels: data.top_countries.map(c => c.country),
                    datasets: [{
                        label: 'Attacks',
                        data: data.top_countries.map(c => c.count),
                        backgroundColor: 'rgba(255, 99, 132, 0.7)',
                        borderColor: 'rgba(255, 99, 132, 1)',
                        borderWidth: 1
                    }]
                },
                options: {
                    responsive: true,
                    maintainAspectRatio: true,
                    scales: {
                        y: {
                            beginAtZero: true
                        }
                    }
                }
            });
            
            // Timeline Chart
            if (charts.timeline) charts.timeline.destroy();
            const timelineLabels = Object.keys(data.timeline).slice(-24);
            const timelineData = timelineLabels.map(k => data.timeline[k]);
            charts.timeline = new Chart(document.getElementById('timelineChart'), {
                type: 'line',
                data: {
                    labels: timelineLabels.map(t => t.slice(-5)),
                    datasets: [{
                        label: 'Attacks per Hour',
                        data: timelineData,
                        borderColor: 'rgba(54, 162, 235, 1)',
                        backgroundColor: 'rgba(54, 162, 235, 0.2)',
                        tension: 0.4,
                        fill: true
                    }]
                },
                options: {
                    responsive: true,
                    maintainAspectRatio: true
                }
            });
            
            // Username Chart
            if (charts.username) charts.username.destroy();
            charts.username = new Chart(document.getElementById('usernameChart'), {
                type: 'doughnut',
                data: {
                    labels: data.top_usernames.map(u => u.username),
                    datasets: [{
                        data: data.top_usernames.map(u => u.count),
                        backgroundColor: [
                            '#FF6384', '#36A2EB', '#FFCE56', '#4BC0C0', '#9966FF',
                            '#FF9F40', '#FF6384', '#C9CBCF', '#4BC0C0', '#FF6384'
                        ]
                    }]
                },
                options: {
                    responsive: true,
                    maintainAspectRatio: true
                }
            });
            
            // Password Chart
            if (charts.password) charts.password.destroy();
            charts.password = new Chart(document.getElementById('passwordChart'), {
                type: 'bar',
                data: {
                    labels: data.top_passwords.map(p => p.password.substring(0, 15)),
                    datasets: [{
                        label: 'Usage Count',
                        data: data.top_passwords.map(p => p.count),
                        backgroundColor: 'rgba(153, 102, 255, 0.7)',
                        borderColor: 'rgba(153, 102, 255, 1)',
                        borderWidth: 1
                    }]
                },
                options: {
                    responsive: true,
                    maintainAspectRatio: true,
                    indexAxis: 'y'
                }
            });
        }
        
        function updateTables(data) {
            // IP Table
            const ipTable = document.querySelector('#ip-table tbody');
            ipTable.innerHTML = '';
            data.top_ssh_ips.forEach((item, i) => {
                const row = ipTable.insertRow();
                row.innerHTML = `
                    <td>${i + 1}</td>
                    <td>${item.location.flag || '❓'}</td>
                    <td>${item.ip}</td>
                    <td>${item.location.city || 'Unknown'}, ${item.location.country || 'Unknown'}</td>
                    <td><strong>${item.count}</strong></td>
                `;
            });
            
            // Recent Attacks Table
            const recentTable = document.querySelector('#recent-table tbody');
            recentTable.innerHTML = '';
            data.recent_attacks.reverse().slice(0, 15).forEach(attack => {
                const row = recentTable.insertRow();
                const time = new Date(attack.time).toLocaleTimeString();
                row.innerHTML = `
                    <td>${time}</td>
                    <td>${attack.client}</td>
                    <td><code>${attack.username}</code></td>
                    <td><code>${attack.password}</code></td>
                `;
            });
        }
        
        // Initial load
        updateDashboard();
        
        // Auto-refresh every 10 seconds
        setInterval(updateDashboard, 10000);
    </script>
</body>
</html>'''

def create_template():
    os.makedirs('templates', exist_ok=True)
    with open('templates/dashboard.html', 'w') as f:
        f.write(HTML_TEMPLATE)
    print("✓ Created templates/dashboard.html")

if __name__ == '__main__':
    print("""
    ╔═══════════════════════════════════════════════════════╗
    ║  Advanced GeoIP-Based Intrusion Analytics            ║
    ║  & Visualization Dashboard                           ║
    ╚═══════════════════════════════════════════════════════╝
    """)
    
    create_template()
    
    print("\n🌐 Starting visualization dashboard...")
    print(f"📂 Using logs: ssh_honeypot.log, http_honeypot.log")
    print(f"\n🔗 Dashboard URL: http://localhost:5000")
    print(f"⚠️  Press Ctrl+C to stop\n")
    
    app.run(host='0.0.0.0', port=5000, debug=False)
