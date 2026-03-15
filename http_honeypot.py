#!/usr/bin/env python3
# http_honeypot.py
from http.server import BaseHTTPRequestHandler, HTTPServer
import json, os
from datetime import datetime

LOGFILE = "http_honeypot.log"
os.umask(0)

class HPHandler(BaseHTTPRequestHandler):
    def log_request_data(self):
        data = {
            "time": datetime.utcnow().isoformat() + "Z",
            "client": self.client_address[0],
            "method": self.command,
            "path": self.path,
            "headers": dict(self.headers)
        }
        with open(LOGFILE, "a") as f:
            f.write(json.dumps(data) + "\n")

    def do_GET(self):
        self.log_request_data()
        self.send_response(200)
        self.send_header("Content-type","text/html")
        self.end_headers()
        self.wfile.write(b"<html><body><h1>OK</h1></body></html>")

    def do_POST(self):
        self.log_request_data()
        self.send_response(200)
        self.end_headers()

if __name__ == "__main__":
    server = HTTPServer(("0.0.0.0", 8080), HPHandler)
    print("HTTP honeypot listening on :8080")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        server.server_close()
