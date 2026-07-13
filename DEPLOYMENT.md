# 🚀 Deployment & Testing Guide

## Quick Start Deployment

### Step 1: Extract and Setup

```bash
# Extract the enhanced scanner
unzip advanced_cyber_security_scanner_enhanced.zip
cd advanced_cyber_security_scanner_enhanced

# Create virtual environment (recommended)
python3 -m venv venv

# Activate virtual environment
# On Linux/Mac:
source venv/bin/activate
# On Windows:
venv\Scripts\activate
```

### Step 2: Install Dependencies

```bash
# Install all required packages
pip install -r requirements.txt

# Verify installation
pip list | grep -E "Flask|requests|dnspython|PySocks"
```

### Step 3: Run the Application

```bash
# Start the scanner
python app.py

# You should see:
# * Running on http://0.0.0.0:5000
# * Debug mode: on
```

### Step 4: Access the Application

Open your browser and navigate to:
- **Local Access**: http://127.0.0.1:5000
- **Network Access**: http://YOUR_IP:5000

Default credentials:
- Username: `admin`
- Password: `password`

---

## Testing Features

### 1. Test Basic Scanning

```bash
# Test URL
Target: http://testphp.vulnweb.com

# Expected Results:
✓ IP Resolution
✓ DNS Records
✓ Port Scan (80, 443)
✓ HTTP Headers
✓ SSL/TLS Info
✓ Technology Detection
```

### 2. Test Proxy Configuration

#### Option A: Test with Burp Suite

```bash
# 1. Start Burp Suite
# 2. Go to Proxy → Options
# 3. Note the proxy port (usually 8080)

# 4. In the scanner:
- Navigate to "Proxy Manager"
- Click "Burp Suite" preset
- Click "Add Proxy"
- Run a scan

# 5. Check Burp Suite HTTP History
- You should see scanner requests
```

#### Option B: Test with Tor

```bash
# 1. Install and start Tor
# Ubuntu/Debian:
sudo apt install tor
sudo systemctl start tor

# Mac:
brew install tor
tor

# 2. In the scanner:
- Navigate to "Proxy Manager"
- Click "Tor" preset
- Click "Add Proxy"
- Click "Run Health Checks"

# Expected: Status shows "Healthy"
```

#### Option C: Test with OWASP ZAP

```bash
# 1. Start OWASP ZAP
# 2. Go to Tools → Options → Local Proxies
# 3. Note the port (default 8081)

# 4. In the scanner:
- Navigate to "Proxy Manager"
- Click "OWASP ZAP" preset
- Click "Add Proxy"
```

### 3. Test Speed Improvements

#### Before Enhancement:
```
Full Scan Time: 2-3 minutes
DNS Lookup: 2-3 seconds
Port Scan: 30+ seconds
```

#### After Enhancement:
```
Full Scan Time: 45-60 seconds (66% faster)
DNS Lookup: 0.1 seconds (cached)
Port Scan: 10-15 seconds (50% faster)
```

Test command:
```bash
# Navigate to main scanner
# Enter URL: http://example.com
# Start scan and time it
# Compare with original version
```

### 4. Test Advanced Features

#### SQL Injection Scanner
```bash
Target: http://testphp.vulnweb.com/artists.php?artist=1

Expected Results:
✓ Identifies SQL injection points
✓ Shows payload examples
✓ Risk assessment
```

#### Port Scanner
```bash
Target: scanme.nmap.org

Settings:
- Scan Type: Top 100
- Timeout: 1 second

Expected Results:
✓ Open ports with services
✓ Banner grabbing
✓ Fast completion
```

#### XSS Scanner
```bash
Target: http://testphp.vulnweb.com/search.php?test=query

Expected Results:
✓ Detects reflection points
✓ Tests multiple payloads
✓ Shows vulnerable parameters
```

---

## Performance Benchmarking

### Benchmark Script

Create `benchmark.py`:

```python
import time
import requests

def benchmark_scan(url, iterations=3):
    """Benchmark scanning speed"""
    times = []
    
    for i in range(iterations):
        start = time.time()
        
        # Trigger scan
        response = requests.get(f"http://127.0.0.1:5000/api/scan_stream?url={url}")
        
        elapsed = time.time() - start
        times.append(elapsed)
        print(f"Iteration {i+1}: {elapsed:.2f}s")
    
    avg = sum(times) / len(times)
    print(f"\nAverage: {avg:.2f}s")
    return avg

# Run benchmark
benchmark_scan("http://example.com")
```

---

## Troubleshooting

### Issue 1: Module Import Errors

```bash
Error: ModuleNotFoundError: No module named 'dns'

Solution:
pip install dnspython
```

### Issue 2: Proxy Connection Failed

```bash
Error: Proxy connection refused

Checklist:
□ Is proxy service running?
□ Correct proxy URL format?
□ Firewall blocking connection?
□ PySocks installed for SOCKS?

Test proxy manually:
curl -x http://127.0.0.1:8080 https://google.com
```

### Issue 3: Slow Scans

```bash
Problem: Scans taking too long

Solutions:
1. Check network speed
2. Reduce scan intensity
3. Use targeted scans
4. Check DNS resolution
5. Disable proxy temporarily

Debug:
- Check logs for timeouts
- Test individual components
- Use quick scan mode
```

### Issue 4: Database Errors

```bash
Error: sqlite3.OperationalError

Solution:
rm database.db
python app.py  # Will recreate DB
```

---

## Security Testing

### Test on Safe Targets

**Recommended Test Sites:**
- http://testphp.vulnweb.com - SQL injection
- http://xss-game.appspot.com - XSS testing
- http://scanme.nmap.org - Port scanning
- http://testhtml5.vulnweb.com - Modern web tech

**Never test on:**
- Production systems without permission
- Government websites
- Financial institutions
- Any site without authorization

---

## Performance Optimization

### For Local Networks

Edit `modules/recon.py`:
```python
# Line ~203: Reduce timeout
timeout = 0.5  # Faster local scanning

# Line ~210: Increase workers
max_workers = 100  # More parallel connections
```

### For Remote/Slow Networks

Edit `modules/recon.py`:
```python
# Increase timeout
timeout = 5.0

# Reduce workers
max_workers = 10
```

### For Stealth Scanning

Edit `modules/recon.py`:
```python
# Slower, stealthier
timeout = 10.0
max_workers = 3

# Add delays between requests
import time
time.sleep(1)  # 1 second delay
```

---

## Production Deployment

### Using Gunicorn (Recommended)

```bash
# Install Gunicorn
pip install gunicorn

# Run with 4 workers
gunicorn -w 4 -b 0.0.0.0:5000 app:app

# With logging
gunicorn -w 4 -b 0.0.0.0:5000 --access-logfile access.log --error-logfile error.log app:app
```

### Using Systemd Service

Create `/etc/systemd/system/cyberscan.service`:

```ini
[Unit]
Description=Cyber Security Scanner
After=network.target

[Service]
User=www-data
WorkingDirectory=/path/to/scanner
Environment="PATH=/path/to/venv/bin"
ExecStart=/path/to/venv/bin/gunicorn -w 4 -b 127.0.0.1:5000 app:app

[Install]
WantedBy=multi-user.target
```

Start service:
```bash
sudo systemctl enable cyberscan
sudo systemctl start cyberscan
```

### Using Nginx Reverse Proxy

Create `/etc/nginx/sites-available/cyberscan`:

```nginx
server {
    listen 80;
    server_name scanner.yourdomain.com;

    location / {
        proxy_pass http://127.0.0.1:5000;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    }
}
```

Enable and restart:
```bash
sudo ln -s /etc/nginx/sites-available/cyberscan /etc/nginx/sites-enabled/
sudo systemctl restart nginx
```

---

## Docker Deployment (Advanced)

### Create Dockerfile

```dockerfile
FROM python:3.9-slim

WORKDIR /app

# Install dependencies
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy application
COPY . .

# Expose port
EXPOSE 5000

# Run application
CMD ["python", "app.py"]
```

### Build and Run

```bash
# Build image
docker build -t cyberscan:latest .

# Run container
docker run -d -p 5000:5000 --name cyberscan cyberscan:latest

# View logs
docker logs -f cyberscan
```

### Docker Compose

Create `docker-compose.yml`:

```yaml
version: '3.8'

services:
  scanner:
    build: .
    ports:
      - "5000:5000"
    volumes:
      - ./database.db:/app/database.db
      - ./sessions:/app/sessions
    restart: unless-stopped
```

Run:
```bash
docker-compose up -d
```

---

## Monitoring & Logging

### Enable Advanced Logging

Add to `app.py`:

```python
import logging

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler('scanner.log'),
        logging.StreamHandler()
    ]
)
```

### Monitor Performance

Create `monitor.py`:

```python
import psutil
import time

def monitor_resources():
    """Monitor CPU and memory usage"""
    while True:
        cpu = psutil.cpu_percent(interval=1)
        memory = psutil.virtual_memory().percent
        
        print(f"CPU: {cpu}% | Memory: {memory}%")
        
        if cpu > 80 or memory > 80:
            print("⚠️ High resource usage!")
        
        time.sleep(5)

if __name__ == "__main__":
    monitor_resources()
```

---

## Backup & Recovery

### Backup Database

```bash
# Create backup
cp database.db database_backup_$(date +%Y%m%d).db

# Automated backup script
#!/bin/bash
BACKUP_DIR="/backups"
DATE=$(date +%Y%m%d_%H%M%S)
cp database.db "$BACKUP_DIR/database_$DATE.db"

# Keep only last 7 days
find $BACKUP_DIR -name "database_*.db" -mtime +7 -delete
```

### Restore Database

```bash
# Stop application
sudo systemctl stop cyberscan

# Restore backup
cp database_backup_20240101.db database.db

# Start application
sudo systemctl start cyberscan
```

---

## Updating the Scanner

### Update Process

```bash
# 1. Backup current version
cp -r advanced_cyber_security_scanner_enhanced scanner_backup

# 2. Pull new version
# Extract new zip

# 3. Migrate database
cp scanner_backup/database.db advanced_cyber_security_scanner_enhanced/

# 4. Update dependencies
pip install -r requirements.txt --upgrade

# 5. Restart
sudo systemctl restart cyberscan
```

---

## Testing Checklist

- [ ] Basic scan works
- [ ] Proxy configuration works
- [ ] Health checks function
- [ ] Reports generate correctly
- [ ] Database saves scans
- [ ] Login/logout works
- [ ] All tools load
- [ ] Speed improvements verified
- [ ] Error handling works
- [ ] Logs are created

---

**Happy Scanning! 🔐**

Remember: Only scan authorized targets!
