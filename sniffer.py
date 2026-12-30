
from scapy.all import sniff, IP, TCP, UDP, ICMP
from datetime import datetime
import csv

INTERFACE = "Intel(R) Wi-Fi 6 AX201 160MHz"

packet_count = 0
protocol_count = {
    "TCP": 0,
    "UDP": 0,
    "ICMP": 0,
    "Other": 0
}

def process_packet(packet):
    global packet_count

    if IP not in packet:
        return

    packet_count += 1

    source_ip = packet[IP].src
    destination_ip = packet[IP].dst
    packet_size = len(packet)
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    if TCP in packet:
        protocol = "TCP"
        source_port = packet[TCP].sport
        destination_port = packet[TCP].dport

    elif UDP in packet:
        protocol = "UDP"
        source_port = packet[UDP].sport
        destination_port = packet[UDP].dport

    elif ICMP in packet:
        protocol = "ICMP"
        source_port = "-"
        destination_port = "-"

    else:
        protocol = "Other"
        source_port = "-"
        destination_port = "-"

    protocol_count[protocol] += 1

    print("\n========== NETWORK SNIFFER ==========")
    print("Packet Number:", packet_count)
    print("Time:", timestamp)
    print("Source IP:", source_ip)
    print("Destination IP:", destination_ip)
    print("Protocol:", protocol)
    print("Source Port:", source_port)
    print("Destination Port:", destination_port)
    print("Packet Size:", packet_size, "Bytes")
    print("=====================================")

    csv_writer.writerow({
        "Packet Number": packet_count,
        "Timestamp": timestamp,
        "Source IP": source_ip,
        "Destination IP": destination_ip,
        "Protocol": protocol,
        "Source Port": source_port,
        "Destination Port": destination_port,
        "Packet Size": packet_size
    })

    csv_file.flush()


print("\nStarting Network Sniffer...")
print("Interface:", INTERFACE)
print("CSV export enabled.")
print("Press CTRL + C to stop.")

try:
    with open(
        "captured_packets.csv",
        "w",
        newline="",
        encoding="utf-8"
    ) as csv_file:

        csv_writer = csv.DictWriter(
            csv_file,
            fieldnames=[
                "Packet Number",
                "Timestamp",
                "Source IP",
                "Destination IP",
                "Protocol",
                "Source Port",
                "Destination Port",
                "Packet Size"
            ]
        )

        csv_writer.writeheader()

        try:
            sniff(
                iface=INTERFACE,
                filter="ip",
                prn=process_packet,
                store=False
            )

        except KeyboardInterrupt:
            print("\nSniffer stopped.")

finally:
    print("\nTotal packets:", packet_count)
    print("Protocol Summary:", protocol_count)
    print("CSV file: captured_packets.csv")
