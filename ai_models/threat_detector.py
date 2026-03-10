import re
from urllib.parse import urlparse

def scan_phishing_url(url):
    """
    Basic rule-based phishing URL scanner.
    Returns (is_phishing: bool, risk_score: int, reasons: list)
    """
    score = 0
    reasons = []
    
    # Check length
    if len(url) > 75:
        score += 3
        reasons.append("URL length is unusually long (>75 characters)")

    # Suspicious char @
    if "@" in url:
        score += 5
        reasons.append("Contains '@' symbol, often used to hide real domain")

    # Has IP instead of domain
    domain = urlparse(url).netloc
    if re.match(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$", domain):
        score += 5
        reasons.append("Uses IP address instead of domain name")

    # Phishing keywords
    keywords = ['login', 'update', 'secure', 'account', 'verify', 'banking', 'paypal']
    for kw in keywords:
        if kw in url.lower():
            score += 2
            reasons.append(f"Contains suspicious keyword: '{kw}'")
            
    # Multiple subdomains
    if domain.count('.') > 3:
        score += 3
        reasons.append("Unusually high number of subdomains")

    is_phishing = score >= 5
    return is_phishing, score, reasons

def scan_malware_link(url):
    """
    Basic rule-based malware link scanner.
    """
    suspicious_extensions = ['.exe', '.zip', '.rar', '.js', '.scr', '.bat', '.sh']
    path = urlparse(url).path.lower()
    
    for ext in suspicious_extensions:
        if path.endswith(ext):
            return True, f"Link points to a potentially malicious executable or archive ({ext})"
            
    return False, "Link appears safe"
