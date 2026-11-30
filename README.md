# Network Asset Scanner 📡

A Python network reconnaissance tool built to show an understanding of **Layer 2 (Data Link)** communication and **ARP (Address Resolution Protocol)**.

## 🛠️ Overview
The scanner broadcasts ARP "who-has" requests across a local network and collects the replies to map each device's **IP address** to its **MAC (hardware) address**. It then identifies the device manufacturer and can optionally check for open TCP ports and look up hostnames.

## 🚀 Features
* **Custom packet crafting:** Uses Scapy to build Ethernet broadcast frames and ARP requests.
* **Automatic subnet detection:** With no target given, it reads the routing table and scans the network you're connected to.
* **Finds hosts that ignore ping:** Devices must answer ARP to talk on a LAN, so ARP finds hosts that drop ICMP.
* **Vendor identification:** Matches each MAC address prefix (OUI) to a manufacturer, e.g. `Apple, Inc.` or `TP-LINK`.
* **Optional TCP port check:** A multithreaded connect scan of chosen ports (`22,80,443`, `1-1024` or `common`).
* **Optional reverse-DNS hostnames** (`--resolve`).
* **JSON and CSV export** for reports or further analysis.
* **Input validation and clear errors:** Rejects invalid or oversized ranges (anything over a /16) and explains missing drivers or permissions.

## 📋 Prerequisites
1. **Python 3.10+**
2. **Scapy:** `pip install -r requirements.txt`
3. **Npcap (Windows only):** Install it from [npcap.com](https://npcap.com) with **"WinPcap API-compatible Mode"** ticked. It's needed to send raw packets.
4. **Administrator / root privileges:** Raw packet sending needs elevated permissions.

## ⚙️ Usage
```bash
# Auto-detect your local subnet and scan it
python scanner.py

# Scan a specific range
python scanner.py 192.168.0.0/24

# Add hostnames and check common service ports
python scanner.py 192.168.0.0/24 --resolve -p common

# Save results
python scanner.py 192.168.0.0/24 -p 22,80,443 --json hosts.json --csv hosts.csv
```

| Option | Description |
|---|---|
| `target` | IPv4 address or CIDR range (default: auto-detect) |
| `-t, --timeout` | Seconds to wait for ARP replies (default: 2) |
| `-r, --retries` | Extra ARP rounds for hosts that missed the first one (default: 1) |
| `-p, --ports` | TCP ports to test: `22,80`, `1-1024` or `common` |
| `--port-timeout` | Seconds per TCP connection attempt (default: 0.5) |
| `--resolve` | Look up hostnames with reverse DNS |
| `--json FILE` / `--csv FILE` | Export results |

Example output:
```
[*] ARP scanning 192.168.0.0/24 (256 addresses)...
[*] Found 3 host(s); testing 3 TCP port(s) on each...

IP Address      MAC Address        Vendor                      Open Ports
-------------------------------------------------------------------------
192.168.0.1     3c:84:6a:12:34:56  TP-LINK TECHNOLOGIES CO.,LT 80, 443
192.168.0.105   f0:18:98:ab:cd:ef  Apple, Inc.                 -
192.168.0.199   00:50:56:aa:bb:cc  VMware, Inc.                22

[*] 3 device(s) found.
```

### 🐳 Docker
No Python or Npcap install is needed on the host. The container uses host networking, drops every Linux capability except `NET_RAW` and has a read-only filesystem.

> ⚠️ **Scanning your real LAN from Docker needs a Linux host** (e.g. a Raspberry Pi, a home server or a Linux laptop). Docker Desktop on Windows and macOS runs containers inside a VM, so ARP only reaches Docker's internal network (`192.168.65.0/24`). Even Docker Desktop's "host networking" option forwards TCP/UDP only, not ARP. On Windows, run `scanner.py` natively with Npcap instead.

```bash
docker compose build
docker compose run --rm scanner                                   # auto-detect and scan
docker compose run --rm scanner 192.168.0.0/24 -p common --resolve --json hosts.json
# exports appear in ./results/
```

Plain `docker run` equivalent:
```bash
docker build -t network-scanner .
docker run --rm --network host --cap-drop ALL --cap-add NET_RAW -v "$PWD/results:/results" \
    network-scanner 192.168.0.0/24 --csv hosts.csv
```

## 🖥️ Part of the Security Console
The scanner also powers the network side of the [**Security Console**](https://github.com/Mjubane5/security-console). It adds scheduled scans, a device inventory, new-device alerts, Prometheus metrics and Grafana dashboards.

## 🧪 Running the tests
The tests mock the network layer, so they run without Npcap or admin rights:
```bash
python -m unittest discover -s tests -v
```

## ⚠️ Networking lessons learned
While developing this on the University of Fort Hare (UFH) network, I ran into **client isolation** and **port blocks**. The project helped me understand:
* **Layer 2 vs Layer 3:** Why ARP scans are more "honest" than pings.
* **Security constraints:** How managed Wi-Fi networks stop devices from talking to each other.
* **Firewall limitations:** Working around network blocks (e.g. SSH port 22) by switching to HTTPS.

## ⚖️ Ethical disclaimer
This tool is for education and authorised security testing only. Scanning networks without permission is illegal and unethical.
