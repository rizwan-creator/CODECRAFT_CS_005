from scapy.all import sniff
from scapy.layers.inet import IP, TCP, UDP, ICMP

def packet_callback(packet):
    # Check if the packet has an IP layer
    if IP in packet:
        src_ip = packet[IP].src
        dst_ip = packet[IP].dst
        proto = packet[IP].proto

        # Determine Protocol Name
        if proto == 6:
            protocol_name = "TCP"
        elif proto == 17:
            protocol_name = "UDP"
        elif proto == 1:
            protocol_name = "ICMP"
        else:
            protocol_name = "Other"

        # Print basic details
        print(f"\n[+] Source: {src_ip} -> Destination: {dst_ip} | Protocol: {protocol_name}")

        # Try to display payload data (if visible)
        if TCP in packet or UDP in packet:
            try:
                # We limit payload to 50 characters so screen doesn't get messy
                payload = bytes(packet[TCP].payload) if TCP in packet else bytes(packet[UDP].payload)
                if len(payload) > 0:
                    print(f"    Payload (First 50 bytes): {payload[:50]}")
            except:
                pass

def main():
    print("--- Network Packet Sniffer ---")
    print("Capturing packets... (Press Ctrl+C to stop)")
    
    # sniff() creates the loop. count=0 means infinite.
    # store=False tells it not to keep packets in RAM (saves memory)
    try:
        sniff(prn=packet_callback, count=0, store=False) 
    except KeyboardInterrupt:
        print("\nStopping sniffer.")
    except Exception as e:
        print(f"\nError: {e}")
        print("Tip: Did you run CMD as Administrator?")

if __name__ == "__main__":
    main()