#!/usr/bin/env python3
"""
Mini Firewall in Python using Scapy
Features:
- Sniffs live packets
- Blocks traffic based on rules (IP, Port, Protocol)
- Logs blocked packets into firewall.log
"""

from scapy.all import sniff, IP, TCP, UDP, ICMP
import logging
import time

# ---------------------------
# RULES (customize here)
# ---------------------------
FIREWALL_RULES = {
    "block_ip": ["192.168.1.5"],      # Block traffic to/from this IP
    "block_port": [80, 443],          # Block traffic on ports (HTTP/HTTPS)
    "block_protocol": ["ICMP"],       # Block ICMP (ping)
    "allow_ip": []                    # Override: always allow these IPs
}

# ---------------------------
# LOGGING CONFIG
# ---------------------------
logging.basicConfig(
    filename="firewall.log",
    level=logging.INFO,
    format="%(asctime)s | %(message)s",
)
print("Mini Firewall Started... (Press CTRL+C to stop)")

# ---------------------------
# Packet Filter Logic
# ---------------------------
def check_rules(packet):
    """Return (blocked, reason) based on rules"""
    if IP in packet:
        src = packet[IP].src
        dst = packet[IP].dst

        # Allow list overrides everything
        if src in FIREWALL_RULES["allow_ip"] or dst in FIREWALL_RULES["allow_ip"]:
            return False, "Allowed (whitelisted IP)"

        # Block IP
        if src in FIREWALL_RULES["block_ip"] or dst in FIREWALL_RULES["block_ip"]:
            return True, f"Blocked IP: {src} <-> {dst}"

        # Block Protocol
        if ICMP in packet and "ICMP" in FIREWALL_RULES["block_protocol"]:
            return True, f"Blocked Protocol: ICMP ({src} -> {dst})"

        # Block Ports
        if TCP in packet or UDP in packet:
            sport = packet.sport
            dport = packet.dport
            if sport in FIREWALL_RULES["block_port"] or dport in FIREWALL_RULES["block_port"]:
                return True, f"Blocked Port: {sport}->{dport}"

    return False, "Allowed"

# ---------------------------
# Packet Handler
# ---------------------------
def packet_handler(packet):
    blocked, reason = check_rules(packet)
    if blocked:
        log_msg = f"[BLOCKED] {packet.summary()} | Reason: {reason}"
        print(log_msg)
        logging.warning(log_msg)
    else:
        log_msg = f"[ALLOWED] {packet.summary()}"
        logging.info(log_msg)

# ---------------------------
# Start Sniffing
# ---------------------------
try:
    sniff(prn=packet_handler, store=0)  # store=0 means don’t save packets
except KeyboardInterrupt:
    print("\nFirewall stopped.")
