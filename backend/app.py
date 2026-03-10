import sys
import os
import sqlite3
from flask import Flask, jsonify, request
from flask_cors import CORS
from datetime import datetime
import socket

# Add project root to sys.path to import internal modules
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from database.db_setup import DB_PATH
from ai_models.threat_detector import scan_phishing_url, scan_malware_link
from ai_models.anomaly_detector import load_models, detect_login_anomaly, detect_network_anomaly
from response_engine.responder import log_threat, block_ip, disable_account

app = Flask(__name__, static_folder="../frontend", static_url_path="/")
CORS(app)

# Load Models Once on Startup
try:
    login_model, network_model = load_models()
    print("AI Models Loaded Successfully.")
except Exception as e:
    print(f"Error loading models: {e}")
    login_model, network_model = None, None

def get_db_connection():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

# --- API Endpoints ---

@app.route('/')
def index():
    return app.send_static_file('index.html')

@app.route('/dashboard')
def dashboard():
    return app.send_static_file('dashboard.html')

@app.route('/api/stats', methods=['GET'])
def get_stats():
    conn = get_db_connection()
    stats = {}
    stats['total_threats'] = conn.execute('SELECT COUNT(*) FROM threats').fetchone()[0]
    stats['blocked_ips'] = conn.execute('SELECT COUNT(*) FROM blocked_ips').fetchone()[0]
    stats['total_logins'] = conn.execute('SELECT COUNT(*) FROM login_activity').fetchone()[0]
    stats['critical_threats'] = conn.execute("SELECT COUNT(*) FROM threats WHERE severity IN ('High', 'Critical')").fetchone()[0]
    conn.close()
    return jsonify(stats)

@app.route('/api/recent_threats', methods=['GET'])
def recent_threats():
    conn = get_db_connection()
    threats = conn.execute('SELECT * FROM threats ORDER BY timestamp DESC LIMIT 10').fetchall()
    conn.close()
    return jsonify([dict(tx) for tx in threats])

@app.route('/api/login_activity', methods=['GET'])
def get_logins():
    conn = get_db_connection()
    logins = conn.execute('SELECT * FROM login_activity ORDER BY timestamp DESC LIMIT 15').fetchall()
    conn.close()
    return jsonify([dict(tx) for tx in logins])

@app.route('/api/blocked_ips', methods=['GET'])
def get_blocked_ips():
    conn = get_db_connection()
    ips = conn.execute('SELECT * FROM blocked_ips ORDER BY timestamp DESC').fetchall()
    conn.close()
    return jsonify([dict(tx) for tx in ips])

@app.route('/api/scan_url', methods=['POST'])
def scan_url():
    data = request.json
    url = data.get('url', '').strip()
    if not url:
        return jsonify({'error': 'No URL provided'}), 400
        
    import re
    from urllib.parse import urlparse
    
    # Try parsing the URL
    if not re.match(r'^(http|https)://', url):
        parsed_url = urlparse('http://' + url)
        # Use the original if it looks like a clean domain, otherwise it might just be a random string
        url_to_test = 'http://' + url if parsed_url.netloc else url
    else:
        parsed_url = urlparse(url)
        url_to_test = url

    # Basic check for valid domain structure (at least one dot and no spaces)
    if not parsed_url.netloc or '.' not in parsed_url.netloc or ' ' in url:
        return jsonify({
            'status': 'Invalid',
            'type': 'Invalid Format',
            'details': 'Please enter a valid URL or domain (e.g., example.com).',
            'risk_score': 0,
            'url': url
        })

    # Verify if domain exists via DNS
    try:
        socket.gethostbyname(parsed_url.netloc)
    except socket.gaierror:
        return jsonify({
            'status': 'Invalid',
            'type': 'DNS Error',
            'details': f"The domain '{parsed_url.netloc}' does not exist or could not be reached.",
            'risk_score': 0,
            'url': url
        })
        
    try:
        # Check Malware
        is_malware, malware_reason = scan_malware_link(url_to_test)
        if is_malware:
            log_threat("Malware Link", url, "High", malware_reason)
            return jsonify({
                'status': 'Malicious',
                'type': 'Malware link detected',
                'details': malware_reason,
                'risk_score': 10,
                'url': url
            })
            
        # Check Phishing
        is_phishing, score, reasons = scan_phishing_url(url_to_test)
        if is_phishing:
            reason_str = ", ".join(reasons)
            log_threat("Phishing URL", url_to_test, "Medium" if score < 7 else "High", reason_str)
            return jsonify({
                'status': 'Malicious',
                'type': 'Phishing attempt detected',
                'details': reason_str,
                'risk_score': score,
                'url': url
            })
            
        return jsonify({
            'status': 'Safe',
            'type': 'None',
            'details': 'URL appears safe.',
            'risk_score': score,
            'url': url
        })
    except Exception as e:
        return jsonify({'error': f'Scan engine error: {str(e)}'}), 500

@app.route('/api/simulate_login', methods=['POST'])
def simulate_login():
    data = request.json
    if not data:
        return jsonify({'error': 'No data provided'}), 400
    username = data.get('username')
    ip_address = data.get('ip_address')
    if not username or not ip_address:
        return jsonify({'error': 'username and ip_address are required'}), 400
    location = data.get('location', 'Unknown')
    status = data.get('status', 'Success')
    hour = datetime.now().hour
    
    conn = get_db_connection()
    # Log activity
    conn.execute('''
        INSERT INTO login_activity (username, ip_address, location, status) 
        VALUES (?, ?, ?, ?)
    ''', (username, ip_address, location, status))
    
    # Check fail counts in last hour
    recent_fails = conn.execute('''
        SELECT COUNT(*) FROM login_activity 
        WHERE username = ? AND status = 'Failed' 
        AND timestamp >= datetime('now', '-1 hour')
    ''', (username,)).fetchone()[0]
    
    conn.commit()
    conn.close()
    
    # Run Anomaly Detection
    if login_model:
        is_anomaly = detect_login_anomaly(login_model, hour, recent_fails)
        
        if is_anomaly or recent_fails > 5:
            reason = f"Anomalous login behavior detected for {username} from {ip_address}. Failed attempts: {recent_fails}"
            log_threat("Login Anomaly", ip_address, "High", reason)
            
            # Automated Response
            if recent_fails > 8:
                block_ip(ip_address, "Excessive failed logins")
            if recent_fails > 10:
                disable_account(username, "Brute force attack suspected")
                
            return jsonify({'status': 'Blocked or Flagged', 'reason': reason})
            
    return jsonify({'status': 'Logged successfully'})

@app.route('/api/simulate_network', methods=['POST'])
def simulate_network():
    data = request.json
    if not data:
        return jsonify({'error': 'No data provided'}), 400
    try:
        pps = float(data.get('packets_per_second', 100))
        error_rate = float(data.get('error_rate', 0.0))
    except (ValueError, TypeError):
        return jsonify({'error': 'packets_per_second and error_rate must be numbers'}), 400
    source_ip = data.get('source_ip', '192.168.1.100')
    
    if network_model:
        is_anomaly = detect_network_anomaly(network_model, pps, error_rate)
        if is_anomaly:
            reason = f"Abnormal network traffic from {source_ip}. PPS: {pps}, Error Rate: {error_rate:.2f}"
            log_threat("Network Anomaly (DDoS Suspected)", source_ip, "Critical" if pps > 1000 else "High", reason)
            if pps > 500:
                block_ip(source_ip, "DDoS Mitigation")
            return jsonify({'status': 'Attack Detected', 'reason': reason})
            
    return jsonify({'status': 'Traffic Normal'})

if __name__ == '__main__':
    # Always initialize DB on startup (CREATE TABLE IF NOT EXISTS is safe to call always)
    from database.db_setup import init_db
    init_db()
    app.run(debug=True, port=5000)
