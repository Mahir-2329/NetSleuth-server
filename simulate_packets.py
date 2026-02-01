import requests
import random
import time
from datetime import datetime

BACKEND_URL = "http://localhost:8000/test_packet"

# Simulate packet features for ML model (length, ttl, proto, sport, dport, flags)
def random_packet(anomalous=False):
    if anomalous:
        # Outlier values
        return {
            "length": random.randint(1500, 2000),
            "ttl": random.choice([1, 2, 255]),
            "proto": 6,
            "sport": random.randint(1024, 65535),
            "dport": random.randint(1024, 65535),
            "flags": 255
        }
    else:
        # Normal values
        return {
            "length": random.randint(40, 1500),
            "ttl": random.randint(32, 128),
            "proto": 6,
            "sport": random.randint(1024, 65535),
            "dport": random.randint(1024, 65535),
            "flags": 2
        }

# Simulate payloads for DPI
def random_payload(trigger_dpi=False):
    if trigger_dpi:
        return random.choice([
            "SELECT * FROM users WHERE password='admin'",  # SQLi
            "<script>alert('XSS')</script>",                # XSS
            "document.cookie = 'steal'",                   # JS
            "admin:password123"                             # Sensitive
        ])
    else:
        return "Normal payload data " + str(random.randint(1000, 9999))

def simulate():
    print("Simulating packets...")
    for i in range(10):
        # Normal packet
        pkt = random_packet(anomalous=False)
        payload = random_payload(trigger_dpi=False)
        pkt["payload"] = payload
        print(f"[NORMAL] {pkt} | Payload: {payload}")
        requests.post(BACKEND_URL, json=pkt)
        time.sleep(0.5)
    for i in range(5):
        # Anomalous packet
        pkt = random_packet(anomalous=True)
        payload = random_payload(trigger_dpi=False)
        pkt["payload"] = payload
        print(f"[ANOMALY] {pkt} | Payload: {payload}")
        requests.post(BACKEND_URL, json=pkt)
        time.sleep(0.5)
    for i in range(5):
        # DPI-triggering packet
        pkt = random_packet(anomalous=False)
        payload = random_payload(trigger_dpi=True)
        pkt["payload"] = payload
        print(f"[DPI ALERT] {pkt} | Payload: {payload}")
        requests.post(BACKEND_URL, json=pkt)
        time.sleep(0.5)

if __name__ == "__main__":
    simulate() 