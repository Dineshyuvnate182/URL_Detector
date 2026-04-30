import sys
import time
import os
import psutil
from predict import predict_threat
from selenium import webdriver
from selenium.webdriver.chrome.options import Options
from selenium.webdriver.chrome.service import Service
from webdriver_manager.chrome import ChromeDriverManager
from selenium.webdriver.common.proxy import Proxy, ProxyType
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler

URL_TO_TEST = sys.argv[1] if len(sys.argv) > 1 else "http://example.com"

# Setup downloads monitoring
class DownloadHandler(FileSystemEventHandler):
    def __init__(self):
        super().__init__()
        self.malware_detected = False

    def on_created(self, event):
        print(f"[INFO] File detected: {event.src_path}")
        if event.src_path.endswith(".exe"):
            print(f"[INFO] File downloaded: {os.path.basename(event.src_path)}")
            print("⚠️ Malware file (.exe) download detected!")
            self.malware_detected = True

downloads_path = os.path.join(os.getcwd(), 'downloads')
os.makedirs(downloads_path, exist_ok=True)
handler = DownloadHandler()
observer = Observer()
observer.schedule(handler, path=downloads_path, recursive=False)
observer.start()

# Setup Selenium with Proxy (mitmproxy)
print(f"🚀 Starting Sandbox Analysis for: {URL_TO_TEST}")
proxy = Proxy()
proxy.proxy_type = ProxyType.MANUAL
proxy.http_proxy = "127.0.0.1:8080"
proxy.ssl_proxy = "127.0.0.1:8080"

chrome_options = Options()
chrome_options.add_argument("--headless")
chrome_options.add_argument("--no-sandbox")
chrome_options.add_argument("--disable-dev-shm-usage")
chrome_options.add_argument("--ignore-certificate-errors")
chrome_options.proxy = proxy

# Set default download directory
prefs = {"download.default_directory" : downloads_path}
chrome_options.add_experimental_option("prefs", prefs)

driver = webdriver.Chrome(
    service=Service(ChromeDriverManager().install()),
    options=chrome_options
)
driver.set_page_load_timeout(20)

try:
    print(f"[INFO] URL Loaded: {URL_TO_TEST}")
    driver.get(URL_TO_TEST)
except Exception as e:
    print(f"[INFO] Note: Page navigation stopped or timed out.")

# 1. Track Redirects
visited = []
print("🔍 Tracking Redirects...")
# Small loop to catch JavaScript redirects after initial load
for i in range(5):
    try:
        current_url = driver.current_url
        if current_url not in visited:
            visited.append(current_url)
        time.sleep(2)
    except:
        break
        
print(f"[INFO] Redirect count: {len(visited)}")
print(f"[INFO] Redirect chain: {visited}")

# 2. Get HTML -> Phishing Detection
print("🔍 Checking HTML for Phishing Indicators...")
phishing_detected = False
try:
    page_source = driver.page_source
    if "type=\"password\"" in page_source:
        print("   ⚠️ Possible Phishing Page detected (found password field)")
        phishing_detected = True
except:
    pass

time.sleep(5) # Let downloads finish or heavy scripts run

# 3. Network Monitoring Check
print("🔍 Checking Network Logs...")
network_malware_detected = False
log_path = "/app/log.txt"
if os.path.exists(log_path):
    with open(log_path, 'r', errors='ignore') as f:
        log_content = f.read()
        if ".exe" in log_content:
            print("   ⚠️ Malware Download Request Detected in Network Logs (.exe)!")
            network_malware_detected = True

# 4. CPU Monitoring (Cryptojacking)
print("🔍 Checking System CPU for Cryptojacking...")
crypto_jacking = False
for proc in psutil.process_iter(['name', 'cpu_percent']):
    try:
        proc_name = proc.info.get('name', '').lower()
        if "chrome" in proc_name:
            cpu_val = proc.info.get('cpu_percent', 0)
            if cpu_val > 0:
                print(f"[INFO] CPU usage: {cpu_val}%")
            if cpu_val > 80:
                print(f"   ⚠️ Crypto-jacking suspected! Chrome CPU > 80%")
                crypto_jacking = True
    except (psutil.NoSuchProcess, psutil.AccessDenied):
        pass

driver.quit()
observer.stop()
observer.join()

# Calculate Final Score
risk_score = 0
print("\n🚨 FINAL DETECTION ENGINE 🚨")

if len(visited) > 3:
    risk_score += 20
    print("- Suspicious Redirects (> 3)    : +20")
if phishing_detected:
    risk_score += 40
    print("- Password field found          : +40")
if handler.malware_detected or network_malware_detected:
    risk_score += 50
    print("- .exe download detected        : +50")
if crypto_jacking:
    risk_score += 30
    print("- High CPU (Cryptojacking)      : +30")

final_score = min(risk_score, 100)

# >> NEW ML PIPELINE HOOK <<
html_to_analyze = page_source if 'page_source' in locals() else ""
ml_results = predict_threat(URL_TO_TEST, html_to_analyze, len(visited))
ml_score = ml_results["ml_score_100"]

# Combine scores (Max of both)
combined_score = max(final_score, ml_score)

print(f"\n👉 FINAL OUTPUT:")
print(f"URL: {URL_TO_TEST}")
print(f"ML Threat Score (0-100): {ml_score}")
print(f"Rule-based Score: {final_score}")

if combined_score >= 80:
    print("Final Risk Level: High")
elif combined_score >= 40:
    print("Final Risk Level: Medium")
else:
    print("Final Risk Level: Low")

threat_types = []
if phishing_detected: threat_types.append("Phishing")
if handler.malware_detected or network_malware_detected: threat_types.append("Malware")
if crypto_jacking: threat_types.append("Crypto-jacking")
if len(visited) > 3: threat_types.append("Redirect")

# If ML detected a threat independently, append its specific label prediction
if ml_score >= 50 and ml_results['prediction'] not in threat_types and ml_results['prediction'] != 'Benign':
    threat_types.append(ml_results['prediction'] + " (ML Detected)")

if threat_types:
    print(f"Detected threat types: {', '.join(threat_types)}")
else:
    print("Detected threat types: None")
