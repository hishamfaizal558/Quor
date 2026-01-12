# services/capture_service.py

from scapy.all import sniff, IP, TCP, UDP
import threading

capture_running = False
captured_packets = []
sniffer_thread = None


def packet_handler(packet):
    pkt = {}

    if IP in packet:
        pkt["src"] = packet[IP].src
        pkt["dst"] = packet[IP].dst

        if TCP in packet:
            pkt["proto"] = "TCP"
            pkt["sport"] = packet[TCP].sport
            pkt["dport"] = packet[TCP].dport

        elif UDP in packet:
            pkt["proto"] = "UDP"
            pkt["sport"] = packet[UDP].sport
            pkt["dport"] = packet[UDP].dport

        else:
            pkt["proto"] = "OTHER"

        captured_packets.append(pkt)


def _sniffer():
    sniff(
        prn=packet_handler,
        stop_filter=lambda _: not capture_running,
        store=False
    )


def start_capture():
    global capture_running, sniffer_thread
    capture_running = True
    sniffer_thread = threading.Thread(target=_sniffer)
    sniffer_thread.daemon = True
    sniffer_thread.start()

def stop_capture():
    global capture_running
    capture_running = False


def get_packets(limit=50):
    print("PACKETS IN MEMORY =", len(captured_packets))
    return captured_packets[-limit:]




