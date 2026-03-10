import sqlite3
import os
import datetime

DB_PATH = os.path.join(os.path.dirname(__file__), '..', 'database', 'cyber_system.db')

def log_threat(threat_type, source, severity, description):
    """ Logs a threat to the database """
    try:
        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()
        cursor.execute('''
            INSERT INTO threats (threat_type, source, severity, description)
            VALUES (?, ?, ?, ?)
        ''', (threat_type, source, severity, description))
        conn.commit()
        conn.close()
        print(f"Recorded Threat: [ {severity} ] {threat_type} from {source}")
    except Exception as e:
        print(f"Error logging threat: {e}")

def block_ip(ip_address, reason):
    """ Blocks an IP and records it in the database """
    try:
        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()
        
        # Check if already blocked
        cursor.execute("SELECT id FROM blocked_ips WHERE ip_address = ?", (ip_address,))
        if cursor.fetchone():
            conn.close()
            return "IP already blocked."
            
        cursor.execute('''
            INSERT INTO blocked_ips (ip_address, reason)
            VALUES (?, ?)
        ''', (ip_address, reason))
        conn.commit()
        conn.close()
        
        message = f"Simulated Firewall Rule Action: Blocked IP {ip_address}. Reason: {reason}"
        print(message)
        
        # Also log it as a critical threat action logged
        log_threat("Automated Block Action", ip_address, "High", reason)
        return "IP blocked successfully."
    except Exception as e:
        print(f"Error blocking IP: {e}")
        return "Internal error."

def disable_account(username, reason):
    """ Simulates disabling a compromised user account """
    message = f"Warning: Account '{username}' temporarily disabled due to suspicious activity. Reason: {reason}"
    print(message)
    log_threat("Account Disabled", username, "High", reason)
    return message
