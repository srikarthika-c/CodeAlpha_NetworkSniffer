from scapy.all import sniff, IP, TCP, UDP, ICMP, Raw

count = 0

def process(packet):
    global count
    if packet.haslayer(IP):
        count = count + 1
        src = packet[IP].src
        dst = packet[IP].dst
        if packet.haslayer(TCP):
            proto = "TCP"
        elif packet.haslayer(UDP):
            proto = "UDP"
        elif packet.haslayer(ICMP):
            proto = "ICMP"
        else:
            proto = "OTHER"
        size = 0
        if packet.haslayer(Raw):
            size = len(packet[Raw].load)
        print(count, src, "->", dst, proto, size, "bytes")

print("Sniffer started. Press Ctrl+C to stop.")
sniff(prn=process, count=50, store=False)
print("Total packets:", count)
