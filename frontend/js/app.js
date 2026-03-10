const API_BASE = 'http://127.0.0.1:5000/api';

// Tab Switching
function switchTab(tabId, el) {
    document.querySelectorAll('.view-section').forEach(sec => sec.classList.remove('active'));
    document.querySelectorAll('.nav-links li').forEach(li => li.classList.remove('active'));
    document.getElementById(tabId).classList.add('active');
    el.classList.add('active');
    document.getElementById('current-page-title').innerText = el.innerText;
}

function logout() {
    window.location.href = '/';
}

// Fetch Stats
async function fetchStats() {
    try {
        const res = await fetch(`${API_BASE}/stats`);
        const data = await res.json();
        document.getElementById('stat-total-threats').innerText = data.total_threats;
        document.getElementById('stat-critical-threats').innerText = data.critical_threats;
        document.getElementById('stat-blocked-ips').innerText = data.blocked_ips;
        document.getElementById('stat-total-logins').innerText = data.total_logins;
    } catch (e) {
        console.error("Failed to fetch stats", e);
    }
}

// URL Scanner
async function scanUrl() {
    const urlInput = document.getElementById('scanUrlInput').value;
    if (!urlInput) return alert("Please enter a URL");

    const resultDiv = document.getElementById('scanResult');
    const statusEl = document.getElementById('scanStatus');
    const detailsEl = document.getElementById('scanDetails');
    
    resultDiv.style.display = 'block';
    statusEl.innerText = "Scanning...";
    statusEl.style.color = "var(--text-secondary)";
    detailsEl.innerHTML = "Analyzing URL structure and comparing with threat datasets...";

    try {
        const res = await fetch(`${API_BASE}/scan_url`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ url: urlInput })
        });
        const data = await res.json();
        
        if (data.status === 'Safe') {
            statusEl.innerText = "URL IS SAFE";
            statusEl.style.color = "var(--accent-green)";
        } else if (data.status === 'Invalid') {
            statusEl.innerText = "INVALID URL";
            statusEl.style.color = "orange";
        } else {
            statusEl.innerText = `THREAT DETECTED: Risk Score ${data.risk_score}/10`;
            statusEl.style.color = "var(--accent-red)";
        }
        
        detailsEl.innerHTML = `
            <strong>URL Scanned:</strong> <span style="color: var(--accent-blue);">${data.url || urlInput}</span><br>
            <strong>Type:</strong> ${data.type || 'None'}<br>
            <strong>Details:</strong> ${data.details || 'N/A'}
        `;
        fetchStats(); // Update dashboard stats if threat logged
        fetchThreats();
    } catch (e) {
        statusEl.innerText = "SCAN FAILED";
        detailsEl.innerText = "Connection to response engine lost.";
    }
}

// Data Tables Fetching
async function fetchLogins() {
    try {
        const res = await fetch(`${API_BASE}/login_activity`);
        const data = await res.json();
        const tbody = document.getElementById('loginTableBody');
        tbody.innerHTML = '';
        data.forEach(log => {
            const tr = document.createElement('tr');
            const statusClass = log.status === 'Success' ? 'safe' : 'high';
            tr.innerHTML = `
                <td>${log.timestamp}</td>
                <td>${log.username}</td>
                <td>${log.ip_address}</td>
                <td><span class="badge ${statusClass}">${log.status}</span></td>
            `;
            tbody.appendChild(tr);
        });
    } catch (e) { console.error(e); }
}

async function fetchThreats() {
    try {
        const res = await fetch(`${API_BASE}/recent_threats`);
        const data = await res.json();
        const tbody = document.getElementById('threatsTableBody');
        tbody.innerHTML = '';
        data.forEach(threat => {
            const tr = document.createElement('tr');
            let severityClass = 'medium';
            if(threat.severity === 'High' || threat.severity === 'Critical') severityClass = 'high';
            tr.innerHTML = `
                <td>${threat.timestamp}</td>
                <td>${threat.threat_type}</td>
                <td>${threat.source}</td>
                <td><span class="badge ${severityClass}">${threat.severity}</span></td>
            `;
            tbody.appendChild(tr);
        });
    } catch (e) { console.error(e); }
}

async function fetchBlockedIps() {
    try {
        const res = await fetch(`${API_BASE}/blocked_ips`);
        const data = await res.json();
        const tbody = document.getElementById('blockedTableBody');
        tbody.innerHTML = '';
        data.forEach(ip => {
            const tr = document.createElement('tr');
            tr.innerHTML = `
                <td>${ip.timestamp}</td>
                <td style="color: var(--accent-red); font-weight: bold;">${ip.ip_address}</td>
                <td>${ip.reason}</td>
            `;
            tbody.appendChild(tr);
        });
    } catch (e) { console.error(e); }
}

// Simulations
async function simulateLogin() {
    const username = document.getElementById('simUser').value || 'admin';
    const ip = document.getElementById('simIp').value || '192.168.1.1';
    const status = document.getElementById('simStatus').value;
    
    await fetch(`${API_BASE}/simulate_login`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username, ip_address: ip, status })
    });
    alert("Login event simulated");
    fetchLogins();
    fetchStats();
    fetchThreats();
    fetchBlockedIps();
}

async function simulateNetwork() {
    const pps = document.getElementById('simPps').value || 150;
    const err = document.getElementById('simErrorRate').value || 0.01;
    const ip = document.getElementById('simSourceIp').value || '10.0.0.25';
    
    try {
        const res = await fetch(`${API_BASE}/simulate_network`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ packets_per_second: parseInt(pps), error_rate: parseFloat(err), source_ip: ip })
        });
        const data = await res.json();
        alert(`Simulation Result: ${data.status}\n${data.reason || ""}`);
        fetchStats();
        fetchThreats();
        fetchBlockedIps();
    } catch (e) {
        alert('Network simulation failed: Could not connect to backend server.');
        console.error('simulateNetwork error:', e);
    }
}

// Initializing Charts
function initCharts() {
    Chart.defaults.color = '#94a3b8';
    Chart.defaults.font.family = 'Rajdhani';

    const ctxLine = document.getElementById('threatLineChart').getContext('2d');
    new Chart(ctxLine, {
        type: 'line',
        data: {
            labels: ['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun'],
            datasets: [{
                label: 'Detected Threats',
                data: [12, 19, 3, 5, 2, 24, 10], // Mock data as real history requires complex grouping
                borderColor: '#00ff80',
                backgroundColor: 'rgba(0, 255, 128, 0.1)',
                borderWidth: 2,
                fill: true,
                tension: 0.4
            }]
        },
        options: { responsive: true, maintainAspectRatio: false }
    });

    const ctxPie = document.getElementById('threatPieChart').getContext('2d');
    new Chart(ctxPie, {
        type: 'doughnut',
        data: {
            labels: ['Phishing', 'Malware', 'Login Anomaly', 'Network Attack'],
            datasets: [{
                data: [300, 50, 100, 40],
                backgroundColor: ['#00bfff', '#ff3366', '#ffa500', '#00ff80'],
                borderWidth: 0
            }]
        },
        options: { responsive: true, maintainAspectRatio: false }
    });
}

// On Load
window.onload = () => {
    fetchStats();
    fetchLogins();
    fetchThreats();
    fetchBlockedIps();
    initCharts();
    
    // Auto-refresh stats every 10 seconds
    setInterval(() => {
        fetchStats();
        fetchThreats();
    }, 10000);
};
