Network Traffic Threat Detector

A Python-based network traffic analysis tool designed to analyze PCAP files and detect suspicious network activities.

Project Overview

This project analyzes captured network packets to identify network behavior and potential threats, including TCP port scanning and SYN retransmissions.

Features

- Protocol Statistics (TCP, UDP, ICMP)
- Source and Destination IP Analysis
- TCP and UDP Port Analysis
- TCP SYN Packet Counting
- Port Scan Detection
- SYN Retransmission Detection
- PCAP File Analysis

Technologies Used

- Python 3
- Scapy
- Kali Linux
- tcpdump
- Nmap
- Wireshark

Project Structure

network-traffic-threat-detector/
├── pcaps/
│   ├── lab_traffic.pcap
│   ├── localhost_scan.pcap
│   ├── normal_traffic.pcap
│   └── retransmission_test.pcap
├── reports/
│   └── test_results.txt
├── src/
│   └── packet_analyzer.py
└── README.md

How to Run

Install Scapy:

pip install scapy

Run the analyzer:

python3 src/packet_analyzer.py pcaps/localhost_scan.pcap

You can replace the PCAP filename with another capture file.

Detection Logic

Port Scan Detection

The analyzer monitors TCP SYN-only packets and checks whether one source IP sends SYN packets to 10 or more unique destination ports within a 10-second window for the same destination IP.

SYN Retransmission Detection

The analyzer identifies repeated SYN packets using:

- Source IP
- Destination IP
- Source Port
- Destination Port
- TCP Sequence Number

Repeated matching SYN packets within 3 seconds are counted as possible retransmissions.

Testing Results

Test| Expected Result| Status
Normal Traffic| No Port Scan| PASS
Nmap Port Scan| Port Scan Detected| PASS
SYN Retransmission| 1 Retransmission| PASS

Detailed results are available in "reports/test_results.txt".

Disclaimer

This project is intended for educational purposes and authorized lab environments only.

Port scan and retransmission alerts are heuristic indicators, not definitive proof of malicious activity.
