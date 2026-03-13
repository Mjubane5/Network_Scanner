import scapy.all as scapy

def scan(ip):
    # 1. Create an ARP Request (Asking: "Who has this IP?")
    arp_request = scapy.ARP(pdst=ip)

    # 2. Create an Ethernet Frame (Addressing it to everyone/Broadcast)
    broadcast = scapy.Ether(dst="ff:ff:ff:ff:ff:ff")

    # 3. Combine them into one packet
    arp_request_packet = broadcast/arp_request

    # 4. Send the packet and wait for answers
    # 'timeout=1' means wait 1 second for a response
    answered_list = scapy.srp(arp_request_packet, timeout=1, verbose=False)[0]

    print("IP Address\t\tMAC Address")
    print("-----------------------------------------")

    for element in answered_list:
        # element[1] is the response packet
        print(element[1].psrc + "\t\t" + element[1].hwsrc)

# Run the scan on your home network range
# Most home routers use 192.168.1.1/24 or 192.168.0.1/24
scan("192.168.1.1/24")