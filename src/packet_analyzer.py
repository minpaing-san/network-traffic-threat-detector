from collections import Counter, defaultdict
import sys

from scapy.all import ICMP, IP, TCP, UDP, rdpcap

# Detection Settings
TIME_WINDOW = 10
PORT_THRESHOLD = 10
RETRANSMISSION_WINDOW = 3


def analyze_pcap(file_path):
    print("\n===== NETWORK TRAFFIC THREAT DETECTOR =====")

    packets = rdpcap(file_path)
    print(f"\nTotal Packets: {len(packets)}")

    if len(packets) == 0:
        print("PCAP file is empty.")
        return

    protocols = Counter()
    source_ips = Counter()
    destination_ips = Counter()
    tcp_ports = Counter()
    udp_ports = Counter()

    source_port_map = defaultdict(set)

    syn_packets = 0
    retransmissions = 0

    syn_traffic = defaultdict(list)

    # Store previously observed SYN packets
    seen_syn = {}

    start_time = float(packets[0].time)

    for packet in packets:
        if IP not in packet:
            continue

        source = packet[IP].src
        destination = packet[IP].dst

        source_ips[source] += 1
        destination_ips[destination] += 1

        if TCP in packet:
            protocols["TCP"] += 1

            tcp = packet[TCP]
            destination_port = tcp.dport
            source_port = tcp.sport

            tcp_ports[destination_port] += 1
            source_port_map[source].add(destination_port)

            flags = int(tcp.flags)

            # SYN-only packets
            if flags == 0x02:
                syn_packets += 1
                timestamp = float(packet.time) - start_time

                # Identify a SYN flow
                syn_key = (
                    source,
                    destination,
                    source_port,
                    destination_port,
                    tcp.seq,
                )

                # Check for retransmission
                if syn_key in seen_syn:
                    previous_time = seen_syn[syn_key]
                    if timestamp - previous_time <= RETRANSMISSION_WINDOW:
                        retransmissions += 1
                    else:
                        seen_syn[syn_key] = timestamp
                else:
                    seen_syn[syn_key] = timestamp

                # Store traffic for port scan detection
                connection = (source, destination)
                syn_traffic[connection].append((timestamp, destination_port))

        elif UDP in packet:
            protocols["UDP"] += 1
            udp_ports[packet[UDP].dport] += 1

        elif ICMP in packet:
            protocols["ICMP"] += 1

        else:
            protocols["Other IP"] += 1

    # Protocol Statistics
    print(f"\nTCP SYN Packets: {syn_packets}")
    print(f"SYN Retransmissions: {retransmissions}")

    print("\n--- Protocol Statistics ---")
    for protocol, count in protocols.most_common():
        print(f"{protocol}: {count}")

    # Top Source IPs
    print("\n--- Top Source IPs ---")
    for ip, count in source_ips.most_common(5):
        print(f"{ip}: {count} packets")

    # Top Destination IPs
    print("\n--- Top Destination IPs ---")
    for ip, count in destination_ips.most_common(5):
        print(f"{ip}: {count} packets")

    # TCP Destination Ports
    print("\n--- Top TCP Destination Ports ---")
    for port, count in tcp_ports.most_common(10):
        print(f"Port {port}: {count} packets")

    # UDP Destination Ports
    print("\n--- Top UDP Destination Ports ---")
    for port, count in udp_ports.most_common(10):
        print(f"Port {port}: {count} packets")

    # Source IP to Destination Ports
    print("\n--- Source IP to Destination Ports ---")
    for ip, ports in source_port_map.items():
        print(f"\nSource IP: {ip}")
        print(f"Unique Destination Ports: {len(ports)}")
        print(f"Ports: {sorted(ports)}")

    # Port Scan Detection
    print("\n===== PORT SCAN DETECTION =====")
    print(f"Time Window: {TIME_WINDOW} seconds")
    print(f"Port Threshold: {PORT_THRESHOLD}")

    detected = False

    for (source, destination), records in syn_traffic.items():
        records.sort()

        left = 0
        window_ports = Counter()

        for right in range(len(records)):
            timestamp, destination_port = records[right]
            window_ports[destination_port] += 1

            while timestamp - records[left][0] > TIME_WINDOW:
                old_port = records[left][1]
                window_ports[old_port] -= 1

                if window_ports[old_port] == 0:
                    del window_ports[old_port]

                left += 1

            unique_ports = len(window_ports)

            if unique_ports >= PORT_THRESHOLD:
                detected = True
                print("\n[WARNING] Possible Port Scan")
                print(f"Source IP: {source}")
                print(f"Destination IP: {destination}")
                print(f"Time: {timestamp:.2f} seconds")
                print(f"Unique Ports: {unique_ports}")
                print(f"Ports: {sorted(window_ports.keys())}")
                break

    if not detected:
        print("\nNo possible port scan detected.")

    print("\n===== ANALYSIS COMPLETE =====")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("Usage: python3 src/packet_analyzer.py <pcap_file>")
        sys.exit(1)

    analyze_pcap(sys.argv[1])
