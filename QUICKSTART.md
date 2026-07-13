# ⚡ QUICK START GUIDE

## Get Started in 5 Minutes!

### 📦 Step 1: Installation (2 minutes)

```bash
# Extract the archive
unzip advanced_cyber_security_scanner_enhanced.zip
cd advanced_cyber_security_scanner_enhanced

# Install dependencies
pip install -r requirements.txt
```

### 🚀 Step 2: Run the Scanner (30 seconds)

```bash
python app.py
```

You should see:
```
 * Running on http://0.0.0.0:5000
 * Debug mode: on
```

### 🌐 Step 3: Access the Interface (30 seconds)

Open your browser and go to:
```
http://127.0.0.1:5000
```

**Login with:**
- Username: `admin`
- Password: `password`

### 🎯 Step 4: First Scan (2 minutes)

1. **On the main dashboard**, enter a test URL:
   ```
   http://testphp.vulnweb.com
   ```

2. **Click "Start Scan"**

3. **Watch real-time progress** as it scans:
   - ✓ IP Resolution
   - ✓ DNS Records
   - ✓ Port Discovery
   - ✓ SSL/TLS Analysis
   - ✓ Security Headers
   - ✓ Vulnerability Detection

4. **View Results** in ~60 seconds!

---

## 🛡️ Setup Proxy (Optional - 2 minutes)

### Quick Tor Setup

**If you have Tor installed:**

1. Start Tor:
   ```bash
   # Linux/Mac
   tor
   
   # Or as service
   sudo systemctl start tor
   ```

2. In the scanner:
   - Go to **"Proxy Manager"**
   - Click **"Tor"** preset button
   - Click **"Add Proxy"**
   - ✅ Done! All scans now use Tor

### Quick Burp Suite Setup

**If you have Burp Suite running:**

1. In the scanner:
   - Go to **"Proxy Manager"**
   - Click **"Burp Suite"** preset
   - Click **"Add Proxy"**
   - ✅ All traffic now goes through Burp!

---

## 🎮 Try Different Features

### 1. SQL Injection Scanner
```
Go to: SQL Injection Tool
Target: http://testphp.vulnweb.com/artists.php?artist=1
Click: Scan
```

### 2. Port Scanner
```
Go to: Port Scanner
Target: scanme.nmap.org
Scan Type: Top 100
Click: Start Scan
```

### 3. Admin Finder
```
Go to: Admin Finder
Target: http://testphp.vulnweb.com
Click: Find Admin Panel
```

### 4. XSS Scanner
```
Go to: XSS Scanner
Target: http://testphp.vulnweb.com/search.php?test=query
Click: Scan for XSS
```

---

## 📊 View Reports

1. Go to **"History"** page
2. See all past scans
3. Click any scan to view detailed report
4. Download as needed

---

## ⚙️ Basic Settings

### Change Scan Speed

**Settings → Scan Configuration**

- **Fast**: Quick overview (30s)
- **Normal**: Balanced scan (60s) ← Default
- **Deep**: Comprehensive (120s+)

### Enable Proxy

**Settings → Proxy Configuration**

- Enable "Proxy Protection"
- Enter proxy URL
- Save settings

---

## 🆘 Troubleshooting

### Scanner Won't Start

```bash
# Check Python version (need 3.8+)
python --version

# Reinstall dependencies
pip install -r requirements.txt --force-reinstall
```

### Can't Access in Browser

```bash
# Try this URL instead
http://localhost:5000

# Or find your IP
ip addr show  # Linux
ipconfig      # Windows
```

### Proxy Not Working

```bash
# Test proxy manually
curl -x http://127.0.0.1:8080 https://google.com

# Check if PySocks is installed (for SOCKS)
pip show PySocks
```

---

## 🎓 Learning Path

**Day 1:** Basic scanning
- ✓ Run sample scans
- ✓ Understand results
- ✓ View reports

**Day 2:** Advanced features
- ✓ Try SQL injection scanner
- ✓ Use port scanner
- ✓ Test XSS detection

**Day 3:** Proxy usage
- ✓ Configure proxy
- ✓ Use Tor for anonymity
- ✓ Analyze with Burp Suite

**Week 2:** Professional usage
- ✓ Custom wordlists
- ✓ Advanced settings
- ✓ Report generation
- ✓ API integration

---

## 📚 Documentation

- **Full Manual:** README.md
- **Deployment:** DEPLOYMENT.md
- **Changes:** CHANGELOG.md
- **This Guide:** QUICKSTART.md

---

## ⚠️ Important Reminders

1. **Only scan authorized targets**
2. **Get written permission for production systems**
3. **Respect rate limits**
4. **Review local laws**
5. **Use responsibly**

---

## 🎉 You're Ready!

**Congratulations!** You now have a professional security scanner running.

**Next Steps:**
- Explore all features
- Configure your proxy
- Run comprehensive scans
- Generate reports

**Need help?** Check the full README.md

---

**Happy Scanning! 🔐**

*Remember: With great power comes great responsibility. Scan ethically!*
