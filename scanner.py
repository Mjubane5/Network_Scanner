"""Network Asset Scanner: finds live hosts on a local network with ARP.

Examples:
    python scanner.py                         # auto-detect and scan your local subnet
    python scanner.py 192.168.0.0/24
    python scanner.py 10.0.0.0/24 -p 22,80,443 --resolve
    python scanner.py 192.168.0.0/24 --json hosts.json --csv hosts.csv

Use only on networks you own or have written permission to test.
"""

from __future__ import annotations

import argparse
import csv
import ipaddress
import json
import socket
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass, field
from typing import Iterable, List, Optional, Sequence

MAX_HOSTS = 65536  # refuse anything larger than a /16
COMMON_PORTS = [21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 3306, 3389, 5900, 8080]


@dataclass
class Host:
    ip: str
    mac: str
    vendor: str = "Unknown"
    hostname: str = ""
    open_ports: List[int] = field(default_factory=list)


# --------------------------------------------------------------------- helpers
def parse_network(target: str) -> ipaddress.IPv4Network:
    """Validate a target like '192.168.1.0/24', '192.168.1.1/24' or a single IP."""
    try:
        network = ipaddress.ip_network(target, strict=False)
    except ValueError as exc:
        raise ValueError(f"'{target}' is not a valid IPv4 address or CIDR range") from exc
    if network.version != 4:
        raise ValueError("ARP only works on IPv4 networks")
    if network.num_addresses > MAX_HOSTS:
        raise ValueError(f"{network} has {network.num_addresses} addresses; the limit is a /16")
    return network


def parse_ports(spec: str) -> List[int]:
    """Parse '22,80,8000-8010' or 'common' into a sorted list of ports."""
    if spec.strip().lower() == "common":
        return list(COMMON_PORTS)
    ports = set()
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            start, end = (int(p) for p in part.split("-", 1))
            if start > end:
                raise ValueError(f"invalid port range '{part}'")
            ports.update(range(start, end + 1))
        else:
            ports.add(int(part))
    if not ports or min(ports) < 1 or max(ports) > 65535:
        raise ValueError("ports must be between 1 and 65535")
    return sorted(ports)


def detect_local_network() -> Optional[str]:
    """Work out the subnet of the interface that holds the default route."""
    from scapy.all import conf, get_if_addr

    iface, local_ip, _gw = conf.route.route("0.0.0.0")
    if not local_ip or local_ip == "0.0.0.0":
        # Inside Linux containers Scapy's route table can omit the source
        # address; ask the interface for it instead.
        try:
            local_ip = get_if_addr(iface)
        except Exception:
            local_ip = None
    if not local_ip or local_ip == "0.0.0.0":
        return None
    local = int(ipaddress.IPv4Address(local_ip))
    best = None
    for route in conf.route.routes:
        net, mask, route_iface, addr = route[0], route[1], route[3], route[4]
        if mask in (0, 0xFFFFFFFF) or (local & mask) != net:
            continue
        if addr != local_ip and str(route_iface) != str(iface):
            continue
        if best is None or mask > best[1]:
            best = (net, mask)
    if best is None:
        return f"{local_ip}/24"
    prefix = bin(best[1]).count("1")
    return str(ipaddress.IPv4Network((best[0], prefix)))


def lookup_vendor(mac: str) -> str:
    try:
        from scapy.all import conf

        vendor = conf.manufdb._get_manuf(mac)
    except Exception:
        return "Unknown"
    # Scapy echoes the MAC back when the prefix isn't in its database
    # (e.g. randomised/locally administered addresses).
    if not vendor or vendor.lower() == mac.lower():
        return "Unknown"
    return vendor


def resolve_hostname(ip: str) -> str:
    try:
        return socket.gethostbyaddr(ip)[0]
    except (socket.herror, socket.gaierror, OSError):
        return ""


def check_port(ip: str, port: int, timeout: float) -> bool:
    """TCP connect test: True if something accepted the connection."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        return sock.connect_ex((ip, port)) == 0


# ---------------------------------------------------------------- scanning
def arp_scan(network: str, timeout: float = 2.0, retries: int = 1) -> List[Host]:
    """Broadcast ARP 'who-has' requests and collect the replies.

    Replies are gathered with a sniffer rather than Scapy's srp(): some Wi-Fi
    drivers (notably Intel adapters on Windows) hand frames up with an 802.1Q
    VLAN tag, giving Ether/Dot1Q/ARP, which srp() never matches to the request.
    """
    import scapy.all as scapy

    net = ipaddress.ip_network(network, strict=False)
    hosts: dict = {}

    def on_packet(pkt) -> None:
        arp = pkt.getlayer(scapy.ARP)
        if arp is None or arp.op != 2:  # 2 = "is-at" (reply)
            return
        try:
            ip = ipaddress.ip_address(arp.psrc)
        except ValueError:
            return
        if ip in net:
            hosts[arp.psrc] = Host(ip=arp.psrc, mac=str(arp.hwsrc).lower())

    sniffer = scapy.AsyncSniffer(filter="arp", prn=on_packet, store=False)
    sniffer.start()
    time.sleep(0.3)  # let the capture start before the first request goes out
    request = scapy.Ether(dst="ff:ff:ff:ff:ff:ff") / scapy.ARP(pdst=str(net))
    try:
        for _ in range(1 + max(0, retries)):
            scapy.sendp(request, verbose=False)
            time.sleep(timeout)
    finally:
        sniffer.stop()
    return sorted(hosts.values(), key=lambda h: ipaddress.IPv4Address(h.ip))


def enrich(hosts: Sequence[Host], ports: Iterable[int], resolve: bool, timeout: float, workers: int = 100) -> None:
    """Add vendor names, and optionally hostnames and open ports."""
    ports = list(ports)
    for host in hosts:
        host.vendor = lookup_vendor(host.mac)

    with ThreadPoolExecutor(max_workers=workers) as pool:
        if resolve:
            for host, name in zip(hosts, pool.map(resolve_hostname, [h.ip for h in hosts])):
                host.hostname = name
        if ports:
            jobs = [(h, p) for h in hosts for p in ports]
            results = pool.map(lambda job: check_port(job[0].ip, job[1], timeout), jobs)
            for (host, port), is_open in zip(jobs, results):
                if is_open:
                    host.open_ports.append(port)


# ------------------------------------------------------------------ output
def print_table(hosts: Sequence[Host], show_ports: bool, show_names: bool) -> None:
    columns = [("IP Address", 16), ("MAC Address", 19), ("Vendor", 28)]
    if show_names:
        columns.append(("Hostname", 30))
    if show_ports:
        columns.append(("Open Ports", 0))
    header = "".join(f"{name:<{width}}" if width else name for name, width in columns)
    print(header)
    print("-" * max(len(header), 63))
    for h in hosts:
        row = f"{h.ip:<16}{h.mac:<19}{h.vendor[:27]:<28}"
        if show_names:
            row += f"{(h.hostname or '-')[:29]:<30}"
        if show_ports:
            row += ", ".join(map(str, h.open_ports)) or "-"
        print(row)


def save_json(hosts: Sequence[Host], path: str) -> None:
    with open(path, "w", encoding="utf-8") as handle:
        json.dump([asdict(h) for h in hosts], handle, indent=2)


def save_csv(hosts: Sequence[Host], path: str) -> None:
    with open(path, "w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(["ip", "mac", "vendor", "hostname", "open_ports"])
        for h in hosts:
            writer.writerow([h.ip, h.mac, h.vendor, h.hostname, " ".join(map(str, h.open_ports))])


# --------------------------------------------------------------------- CLI
def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="scanner",
        description="Discover devices on a local network using ARP (Layer 2).",
        epilog="Only scan networks you own or are authorised to test.",
    )
    parser.add_argument("target", nargs="?", help="IPv4 address or CIDR range (default: auto-detect)")
    parser.add_argument("-t", "--timeout", type=float, default=2.0, help="seconds to wait for ARP replies (default: 2)")
    parser.add_argument("-r", "--retries", type=int, default=1, help="extra ARP rounds for missed hosts (default: 1)")
    parser.add_argument("-p", "--ports", help="TCP ports to test on each host, e.g. '22,80,443', '1-1024' or 'common'")
    parser.add_argument("--port-timeout", type=float, default=0.5, help="seconds per TCP connect attempt (default: 0.5)")
    parser.add_argument("--resolve", action="store_true", help="look up hostnames with reverse DNS")
    parser.add_argument("--json", metavar="FILE", help="save results as JSON")
    parser.add_argument("--csv", metavar="FILE", help="save results as CSV")
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_parser().parse_args(argv)

    try:
        ports = parse_ports(args.ports) if args.ports else []
        target = args.target or detect_local_network()
        if not target:
            print("[!] Could not detect your local network; pass a range like 192.168.1.0/24", file=sys.stderr)
            return 2
        network = parse_network(target)
    except ValueError as exc:
        print(f"[!] {exc}", file=sys.stderr)
        return 2
    except ImportError:
        print("[!] Scapy is not installed. Run: pip install -r requirements.txt", file=sys.stderr)
        return 2

    print(f"[*] ARP scanning {network} ({network.num_addresses} addresses)...")
    try:
        hosts = arp_scan(str(network), timeout=args.timeout, retries=args.retries)
    except ImportError:
        print("[!] Scapy is not installed. Run: pip install -r requirements.txt", file=sys.stderr)
        return 2
    except (PermissionError, OSError, RuntimeError) as exc:
        print(f"[!] Could not send packets: {exc}", file=sys.stderr)
        print("    Run as Administrator/root. On Windows, install Npcap with", file=sys.stderr)
        print("    'WinPcap API-compatible Mode' enabled: https://npcap.com", file=sys.stderr)
        return 1

    if not hosts:
        print("[*] No hosts replied. The network may use client isolation, or the range may be wrong.")
        return 0

    if ports:
        print(f"[*] Found {len(hosts)} host(s); testing {len(ports)} TCP port(s) on each...")
    enrich(hosts, ports, args.resolve, args.port_timeout)

    print()
    print_table(hosts, show_ports=bool(ports), show_names=args.resolve)
    print(f"\n[*] {len(hosts)} device(s) found.")

    if args.json:
        save_json(hosts, args.json)
        print(f"[*] Saved JSON to {args.json}")
    if args.csv:
        save_csv(hosts, args.csv)
        print(f"[*] Saved CSV to {args.csv}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
