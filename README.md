# Advanced GeoIP-Based Intrusion Analytics and Visualization

A comprehensive cyber threat intelligence system that deploys active honeypots to capture real-world attack traffic and transforms it into actionable geographic intelligence through automated analysis and interactive visualization.

## Overview

This system deploys SSH and HTTP honeypots on a Kali Linux environment to collect unsolicited attack traffic. Captured events are enriched using GeoIP intelligence and visualized through a real-time dashboard and statistical reporting engine.
The project bridges intrusion detection, geographic attribution, and visual analytics into a unified security research platform.

## Features

### Core Capabilities
- ✅ HTTP Honeypot (Port 8080)
- ✅ SSH Honeypot (Port 2222)
- ✅ Real-time attack logging
- ✅ Automated analysis

### Advanced Features (NEW!)
- 🌍 **GeoIP Location Tracking** - Identify attacker countries and cities
- 🗺️ **Interactive World Map** - Visual attack source mapping
- 📊 **Real-time Dashboard** - Live visualization of attacks
- 📈 **Statistical Charts** - PNG exports for reports
- 🚨 **Persistent Attacker Detection** - Identify brute-force attempts
- 🏴 **Country Flags** - Visual geographic identification

## Quick Start

### 1. Start Honeypots
```bash
./start_honeypots.sh
```

### 2. View Geographic Analysis
```bash
./analyze_geo.py
```

### 3. Launch Visualization Dashboard
```bash
python3 dashboard_visual.py
# Open: http://localhost:5000
```

### 4. Generate Report Charts
```bash
python3 generate_charts.py
# Charts saved to: visualizations/
```

## Components

| File | Purpose |
|------|---------|
| `ssh_honeypot.py` | SSH attack capture |
| `http_honeypot.py` | HTTP request logging |
| `analyze_geo.py` | Geographic analysis with GeoIP |
| `dashboard_visual.py` | Real-time web dashboard |
| `generate_charts.py` | Static chart generation |
| `geoip_data/` | GeoIP database |
| `visualizations/` | Generated PNG charts |

## Architecture
```
Internet → Honeypots → JSON Logs → GeoIP Lookup → Visualization
                                                        ├─ Dashboard
                                                        ├─ Charts
                                                        └─ Maps
```

## Technologies

- **Python 3** - Core language
- **Paramiko** - SSH protocol
- **GeoIP2** - Geographic lookup
- **Flask** - Web dashboard
- **Matplotlib** - Chart generation
- **Leaflet.js** - Interactive maps
- **Chart.js** - Real-time graphs

## Disclaimer

This project is developed strictly for educational and cybersecurity research purposes.
All captured traffic consists of unsolicited internet activity.
No active exploitation or offensive actions were performed.

## Author

[Kshiraja Patri]
October 2025S
