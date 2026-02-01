from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from threading import Thread, Event
from scapy.all import sniff, IP, TCP
from datetime import datetime
import time
from sklearn.ensemble import IsolationForest
import joblib
import os
import numpy as np
import re
from fastapi import Request
from pydantic import BaseModel
from typing import Optional

app = FastAPI()

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],  # Allow all methods
    allow_headers=["*"],  # Allow all headers
)

is_sniffing = False
stop_event = Event()
attack_logs = []
syn_counter = {}

# Load pretrained anomaly detection model
MODEL_PATH = os.path.join(os.path.dirname(__file__), 'anomaly_model.joblib')
if os.path.exists(MODEL_PATH):
    anomaly_model = joblib.load(MODEL_PATH)
else:
    anomaly_model = None  # Model not found; anomaly detection will be skipped

anomaly_logs = []
dpi_logs = []

# Common suspicious patterns for DPI
DPI_PATTERNS = [
    (r"(\bselect\b|\binsert\b|\bupdate\b|\bdelete\b|\bdrop\b|\bunion\b)", "SQLi keyword"),
    (r"(<script>|</script>|<img|onerror=|javascript:)", "XSS attempt"),
    (r"(\balert\b|\bdocument\.cookie\b|\beval\b)", "Suspicious JS keyword"),
    (r"(\bpasswd\b|\bpassword\b|\badmin\b)", "Sensitive keyword")
]

def extract_features(packet):
    # Placeholder: Extract simple features from packet for ML model
    # You can expand this with more sophisticated features
    features = []
    if packet.haslayer(IP):
        features.append(len(packet))  # Packet length
        features.append(packet[IP].ttl)
        features.append(int(packet[IP].proto))
        if packet.haslayer(TCP):
            features.append(packet[TCP].sport)
            features.append(packet[TCP].dport)
            features.append(int(packet[TCP].flags))
        else:
            features += [0, 0, 0]
    else:
        features = [0, 0, 0, 0, 0, 0]
    return np.array(features).reshape(1, -1)

def detect_anomaly(packet):
    global anomaly_logs
    if anomaly_model is not None:
        features = extract_features(packet)
        try:
            pred = anomaly_model.predict(features)
            if pred[0] == -1:
                anomaly_logs.append({
                    "time": datetime.now().strftime("%H:%M:%S"),
                    "source_ip": packet[IP].src if packet.haslayer(IP) else None,
                    "type": "Anomaly",
                    "details": "Anomalous packet detected"
                })
        except Exception as e:
            pass  # Feature extraction or prediction failed

def deep_packet_inspect(packet):
    global dpi_logs
    payload = None
    reason = None
    if packet.haslayer(TCP) and hasattr(packet[TCP], 'payload'):
        try:
            payload = bytes(packet[TCP].payload).decode(errors='ignore')
        except Exception:
            payload = None
    elif packet.haslayer('UDP') and hasattr(packet['UDP'], 'payload'):
        try:
            payload = bytes(packet['UDP'].payload).decode(errors='ignore')
        except Exception:
            payload = None
    if payload:
        for pattern, desc in DPI_PATTERNS:
            if re.search(pattern, payload, re.IGNORECASE):
                dpi_logs.append({
                    "time": datetime.now().strftime("%H:%M:%S"),
                    "source_ip": packet[IP].src if packet.haslayer(IP) else None,
                    "type": "DPI Alert",
                    "details": f"{desc} detected in payload",
                    "payload_snippet": payload[:100]
                })
                break

def detect_syn_flood(packet):
    global attack_logs
    if packet.haslayer(IP) and packet.haslayer(TCP):
        src_ip = packet[IP].src
        if packet[TCP].flags == 'S':
            now = time.time()
            if src_ip not in syn_counter:
                syn_counter[src_ip] = []
            syn_counter[src_ip].append(now)
            # Keep only the last 10 seconds of SYN packets
            syn_counter[src_ip] = [t for t in syn_counter[src_ip] if now - t < 10]

            if len(syn_counter[src_ip]) > 50:
                attack_logs.append({
                    "time": datetime.now().strftime("%H:%M:%S"),
                    "source_ip": src_ip,
                    "attack_type": "SYN Flood",
                    "details": f"{len(syn_counter[src_ip])} SYNs in 10s"
                })
    # Call anomaly detection and DPI for every packet
    detect_anomaly(packet)
    deep_packet_inspect(packet)

def packet_sniffer():
    sniff(iface=r"\Device\NPF_Loopback", prn=detect_syn_flood, store=False, stop_filter=lambda _: stop_event.is_set())

class TestPacket(BaseModel):
    length: int
    ttl: int
    proto: int
    sport: int
    dport: int
    flags: int
    payload: Optional[str] = None

@app.post("/test_packet")
def test_packet(pkt: TestPacket):
    # Create a mock Scapy-like packet object for feature extraction
    class MockTCP:
        def __init__(self, sport, dport, flags, payload):
            self.sport = sport
            self.dport = dport
            self.flags = flags
            self.payload = payload.encode() if payload else b""
    class MockIP:
        def __init__(self, ttl, proto, src="1.2.3.4"):
            self.ttl = ttl
            self.proto = proto
            self.src = src
    class MockPacket:
        def __init__(self, pkt):
            self._ip = MockIP(pkt.ttl, pkt.proto)
            self._tcp = MockTCP(pkt.sport, pkt.dport, pkt.flags, pkt.payload)
            self._len = pkt.length
        def haslayer(self, layer):
            if layer == IP:
                return True
            if layer == TCP:
                return True
            if layer == "UDP":
                return False
            return False
        def __getitem__(self, item):
            if item == IP:
                return self._ip
            if item == TCP:
                return self._tcp
            return None
        def __len__(self):
            return self._len
    mock_pkt = MockPacket(pkt)
    detect_anomaly(mock_pkt)
    deep_packet_inspect(mock_pkt)
    return {"message": "Packet processed for anomaly and DPI detection."}

@app.post("/start")
def start_sniffing():
    global is_sniffing
    if not is_sniffing:
        is_sniffing = True
        stop_event.clear()
        Thread(target=packet_sniffer, daemon=True).start()
        return {"message": "Sniffer started"}
    return {"message": "Already running"}

@app.post("/stop")
def stop_sniffing():
    global is_sniffing
    if is_sniffing:
        stop_event.set()
        is_sniffing = False
        return {"message": "Sniffer stopped"}
    return {"message": "Not running"}

@app.get("/logs")
def get_logs():
    return {"logs": attack_logs}

@app.get("/anomalies")
def get_anomalies():
    return {"anomalies": anomaly_logs}

@app.get("/dpi_alerts")
def get_dpi_alerts():
    return {"dpi_alerts": dpi_logs}
