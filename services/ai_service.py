import warnings
warnings.filterwarnings("ignore", category=UserWarning)

import time
import pandas as pd
import joblib

# Load trained model and scaler ONCE
model = joblib.load("malicious_traffic_model.pkl")
scaler = joblib.load("scaler.pkl")

ai_results = []

flow_stats = {
    "total_fwd_packets": 0,
    "total_bwd_packets": 0,
    "packet_lengths": [],
    "start_time": time.time()
}

def extract_features():
    duration = time.time() - flow_stats["start_time"]
    pkt_len_mean = sum(flow_stats["packet_lengths"]) / max(1, len(flow_stats["packet_lengths"]))

    data = {
        "Flow Duration": duration * 1000,
        "Total Fwd Packets": flow_stats["total_fwd_packets"],
        "Total Backward Packets": flow_stats["total_bwd_packets"],
        "Flow Bytes/s": sum(flow_stats["packet_lengths"]) / max(1, duration),
        "Flow Packets/s": len(flow_stats["packet_lengths"]) / max(1, duration),
        "Packet Length Mean": pkt_len_mean,
        "Packet Length Std": pd.Series(flow_stats["packet_lengths"]).std() or 0,
        "FIN Flag Count": 0,
        "SYN Flag Count": 0,
        "RST Flag Count": 0,
        "ACK Flag Count": 0,
        "Init_Win_bytes_forward": 0,
        "Init_Win_bytes_backward": 0
    }

    return pd.DataFrame([data])

def analyze_packet(packet_len):
    flow_stats["packet_lengths"].append(packet_len)
    flow_stats["total_fwd_packets"] += 1

    # Predict every 20 packets
    if len(flow_stats["packet_lengths"]) >= 20:
        df = extract_features()
        df_scaled = scaler.transform(df)

        prob = model.predict_proba(df_scaled)[0][1]
        label = "MALICIOUS" if prob > 0.99 else "BENIGN"

        ai_results.append({
            "time": time.strftime("%H:%M:%S"),
            "risk": round(float(prob), 3),
            "label": label
        })

        # reset window
        flow_stats["packet_lengths"].clear()
        flow_stats["total_fwd_packets"] = 0
        flow_stats["total_bwd_packets"] = 0
        flow_stats["start_time"] = time.time()

def get_ai_results(limit=100):
    return ai_results[-limit:]
