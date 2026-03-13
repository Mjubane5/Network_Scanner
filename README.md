# Network Asset Scanner 📡

A Python-based network reconnaissance tool created to demonstrate an understanding of **Layer 2 (Data Link)** communication and the **ARP (Address Resolution Protocol)**.

## 🛠️ Overview
This tool scans a local network to identify active devices by broadcasting ARP requests. It captures the response from devices on the network to map their **IP Addresses** to their unique **MAC (Hardware) Addresses**.

## 🚀 Features
* **Custom Packet Crafting:** Uses the Scapy library to forge Ethernet frames and ARP requests.
* **Network Reconnaissance:** Identifies active hosts even if they are configured to ignore standard ICMP "pings."
* **Hardware Identification:** Retrieves the manufacturer-specific MAC address for every responding device.

## 📋 Prerequisites
To run this project, you need:
1. **Python 3.12+**
2. **Scapy Library:** `pip install scapy`
3. **Npcap:** Must be installed in "WinPcap API-compatible Mode" (required for Windows packet injection).
4. **Administrator Privileges:** Sending raw network packets requires elevated permissions.

## ⚠️ Networking Lessons Learned
During development on the University of Fort Hare (UFH) network, I encountered **Client Isolation** and **Port Blocks**. This project helped me understand:
* **Layer 2 vs Layer 3:** Why ARP scans are more "honest" than Pings.
* **Security Constraints:** How managed Wi-Fi networks prevent device-to-device communication.
* **Firewall Limitations:** Navigating network blocks (e.g., SSH Port 22) by switching to HTTPS protocols.

## ⚖️ Ethical Disclaimer
This tool is for educational and authorized security testing purposes only. Scanning networks without permission is illegal and unethical.
