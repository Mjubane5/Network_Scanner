import csv
import json
import os
import socket
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import scanner  # noqa: E402
from scanner import Host  # noqa: E402


class ParsingTests(unittest.TestCase):
    def test_parse_network_accepts_host_bits(self):
        self.assertEqual(str(scanner.parse_network("192.168.1.1/24")), "192.168.1.0/24")

    def test_parse_network_single_ip(self):
        self.assertEqual(scanner.parse_network("10.0.0.5").num_addresses, 1)

    def test_parse_network_rejects_bad_input(self):
        for bad in ["not-an-ip", "300.1.1.1/24", "fe80::/64", "10.0.0.0/8"]:
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                scanner.parse_network(bad)

    def test_parse_ports(self):
        self.assertEqual(scanner.parse_ports("443, 22,80-82"), [22, 80, 81, 82, 443])
        self.assertEqual(scanner.parse_ports("common"), scanner.COMMON_PORTS)

    def test_parse_ports_rejects_bad_ranges(self):
        for bad in ["0", "70000", "90-80", "abc", ""]:
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                scanner.parse_ports(bad)


class PortCheckTests(unittest.TestCase):
    def test_detects_open_and_closed_ports(self):
        server = socket.socket()
        server.bind(("127.0.0.1", 0))
        server.listen()
        port = server.getsockname()[1]
        try:
            self.assertTrue(scanner.check_port("127.0.0.1", port, 1))
        finally:
            server.close()
        self.assertFalse(scanner.check_port("127.0.0.1", port, 1))


class FakeSniffer:
    """Stands in for scapy's AsyncSniffer; sendp() feeds it canned replies."""
    instance = None

    def __init__(self, prn, **kwargs):
        self.prn = prn
        FakeSniffer.instance = self

    def start(self):
        pass

    def stop(self):
        return []


class ScanTests(unittest.TestCase):
    def test_arp_scan_handles_vlan_tags_dedupes_and_filters(self):
        from scapy.all import ARP, Dot1Q, Ether

        replies = [
            Ether() / ARP(op=2, psrc="192.168.0.20", hwsrc="AA:BB:CC:00:00:02"),
            # Intel Wi-Fi on Windows delivers replies with an 802.1Q tag
            Ether() / Dot1Q(vlan=0) / ARP(op=2, psrc="192.168.0.3", hwsrc="aa:bb:cc:00:00:01"),
            Ether() / ARP(op=2, psrc="192.168.0.20", hwsrc="AA:BB:CC:00:00:02"),
            Ether() / ARP(op=1, psrc="192.168.0.99", hwsrc="aa:bb:cc:00:00:09"),  # a request, not a reply
            Ether() / ARP(op=2, psrc="10.0.0.5", hwsrc="aa:bb:cc:00:00:05"),       # outside the target range
        ]

        def fake_sendp(*args, **kwargs):
            for pkt in replies:
                FakeSniffer.instance.prn(pkt)

        with mock.patch("scapy.all.AsyncSniffer", FakeSniffer), \
                mock.patch("scapy.all.sendp", side_effect=fake_sendp) as sendp, \
                mock.patch.object(scanner.time, "sleep"):
            hosts = scanner.arp_scan("192.168.0.0/24", timeout=1, retries=1)
        self.assertEqual(sendp.call_count, 2)  # first round + one retry
        self.assertEqual([h.ip for h in hosts], ["192.168.0.3", "192.168.0.20"])
        self.assertEqual(hosts[1].mac, "aa:bb:cc:00:00:02")

    def test_vendor_lookup(self):
        self.assertEqual(scanner.lookup_vendor("00:50:56:aa:bb:cc"), "VMware, Inc.")

    def test_main_reports_driver_problem(self):
        with mock.patch.object(scanner, "arp_scan", side_effect=OSError("no pcap")):
            self.assertEqual(scanner.main(["192.168.0.0/30"]), 1)

    def test_unknown_vendor_is_not_the_mac(self):
        # Locally administered (randomised) MACs have no vendor entry.
        self.assertEqual(scanner.lookup_vendor("5a:94:ef:e4:0c:dd"), "Unknown")

    def test_main_rejects_invalid_target(self):
        self.assertEqual(scanner.main(["999.1.1.1"]), 2)

    def test_main_end_to_end_with_exports(self):
        fake = [Host("192.168.0.1", "00:50:56:aa:bb:cc")]
        with tempfile.TemporaryDirectory() as tmp, \
                mock.patch.object(scanner, "arp_scan", return_value=fake), \
                mock.patch.object(scanner, "check_port", side_effect=lambda ip, p, t: p == 80):
            j, c = os.path.join(tmp, "out.json"), os.path.join(tmp, "out.csv")
            self.assertEqual(scanner.main(["192.168.0.0/30", "-p", "22,80", "--json", j, "--csv", c]), 0)
            with open(j, encoding="utf-8") as fh:
                data = json.load(fh)
            self.assertEqual(data[0]["open_ports"], [80])
            self.assertEqual(data[0]["vendor"], "VMware, Inc.")
            with open(c, newline="", encoding="utf-8") as fh:
                rows = list(csv.DictReader(fh))
            self.assertEqual(rows[0]["open_ports"], "80")


if __name__ == "__main__":
    unittest.main()
