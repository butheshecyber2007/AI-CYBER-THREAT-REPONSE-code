# AI Cyber Threat Detection and Response System

A modern, web-based cybersecurity platform that acts as a digital security guard using AI/ML to detect cyber threats, phishing, and network anomalies.

## Features
- **Real-Time Dashboard**: Cyber-themed UI to monitor threats, blocked IPs, and logs.
- **Phishing URL Scanner**: Rule-based detection and AI anomaly flagging for malicious URLs.
- **Login Activity Monitor**: Suspicious login simulation with AI `IsolationForest` to block rapid failed login attempts.
- **Network Traffic Monitor**: Detects anomalous simulated network traffic (DDoS scenarios).
- **Automated Response Engine**: Automatically blocks malicious IPs and disables compromised accounts, logging activity to SQLite.

## Prerequisites
To run this project, you need to have **Python 3** installed on your system.
1. Download Python from [python.org](https://www.python.org/downloads/).
2. During installation, make sure to check the box **"Add Python to PATH"**.

## Installation

1. Open a Command Prompt or PowerShell in the project directory (`ai_cyber_system`).
2. Create a virtual environment (optional but recommended):
   ```bash
   python -m venv venv
   # Activate it (Windows)
   venv\Scripts\activate
   ```
3. Install the dependencies:
   ```bash
   pip install -r requirements.txt
   ```

## Running the Platform

1. Start the Flask Backend Server:
   ```bash
   python backend/app.py
   ```
   *The system will automatically initialize the SQLite database and train the AI models on the first run.*
   
2. Open your Web Browser and navigate to:
   [http://127.0.0.1:5000](http://127.0.0.1:5000)

3. **Login**: 
   - Admin ID: `admin` (or anything, currently simulated)
   - Access Code: `anything`

## Using the Dashboard
- **URL Scanner**: Enter a URL such as `http://192.168.1.1/login.php` to see the phishing detection score.
- **Login Monitor**: Simulate failed logins. If you simulate more than 5 rapid failures, the AI response engine will detect a brute-force anomaly and automatically block the IP.
- **Network Monitor**: Send traffic with 500+ Packets Per Second to trigger the DDoS protection firewall rule.

## Tech Stack
- **Frontend**: HTML5, Vanilla JavaScript, CSS3, Chart.js
- **Backend**: Python 3, Flask, SQLite3
- **AI/ML**: Scikit-Learn (Isolation Forest)
