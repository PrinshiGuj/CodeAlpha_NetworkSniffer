#!/usr/bin/env python3
"""
CodeAlpha Cyber Security Internship - Task 1
Basic Network Sniffer (Python + Scapy)

Captures live packets and shows: time, source/destination IP, protocol,
ports, TCP flags and a payload preview. Can also filter (BPF), save to
PCAP/CSV and print a summary at the end.

Use ONLY on networks you own or have permission to monitor.
"""

import argparse
import csv
import os
import sys
from collections import Counter
from datetime import datetime

try:
    from scapy.all import (
        ARP, DNS, DNSQR, ICMP, IP, IPv6, TCP, UDP, Raw, sniff, wrpcap,
    )
except ImportError:
    sys.exit("[!] Scapy installed nathi. Run: pip install scapy")

# Well-known ports -> service name (just for nicer output)
SERVICES = {
    20: "FTP-DATA", 21: "FTP", 22: "SSH", 23: "TELNET", 25: "SMTP",
    53: "DNS", 67: "DHCP", 68: "DHCP", 80: "HTTP", 110: "POP3",
    123: "NTP", 143: "IMAP", 443: "HTTPS", 3306: "MySQL", 3389: "RDP",
}

HTTP_METHODS = (b"GET ", b"POST ", b"PUT ", b"HEAD ", b"DELETE ", b"HTTP/")

stats = Counter()
captured_packets = []
csv_file = None
csv_writer = None
packet_no = 0


def payload_preview(pkt, limit):
    """Return printable preview of the raw payload (non-printable -> '.')."""
    if Raw not in pkt:
        return ""
    data = bytes(pkt[Raw].load)[:limit]
    return "".join(chr(b) if 32 <= b < 127 else "." for b in data)


def service_name(sport, dport):
    return SERVICES.get(dport) or SERVICES.get(sport) or ""


def analyze(pkt, preview_len):
    """Extract useful fields from a packet into a dict."""
    info = {
        "time": datetime.now().strftime("%H:%M:%S"),
        "src": "-", "dst": "-", "proto": "OTHER",
        "sport": "", "dport": "", "flags": "", "service": "",
        "length": len(pkt), "payload": "", "note": "",
    }

    if ARP in pkt:
        a = pkt[ARP]
        info.update(src=a.psrc, dst=a.pdst, proto="ARP")
        info["note"] = "who-has" if a.op == 1 else "is-at"
        return info

    if IP in pkt:
        info["src"], info["dst"] = pkt[IP].src, pkt[IP].dst
    elif IPv6 in pkt:
        info["src"], info["dst"] = pkt[IPv6].src, pkt[IPv6].dst
    else:
        return info

    if TCP in pkt:
        t = pkt[TCP]
        info.update(proto="TCP", sport=t.sport, dport=t.dport,
                    flags=str(t.flags))
        info["service"] = service_name(t.sport, t.dport)
        info["payload"] = payload_preview(pkt, preview_len)
        if Raw in pkt and bytes(pkt[Raw].load).startswith(HTTP_METHODS):
            info["service"] = "HTTP"
    elif UDP in pkt:
        u = pkt[UDP]
        info.update(proto="UDP", sport=u.sport, dport=u.dport)
        info["service"] = service_name(u.sport, u.dport)
        if DNS in pkt and DNSQR in pkt:
            info["service"] = "DNS"
            qname = pkt[DNSQR].qname
            info["note"] = "query: " + (
                qname.decode(errors="ignore") if isinstance(qname, bytes)
                else str(qname))
        else:
            info["payload"] = payload_preview(pkt, preview_len)
    elif ICMP in pkt:
        info.update(proto="ICMP")
        info["note"] = f"type={pkt[ICMP].type} code={pkt[ICMP].code}"

    return info


def print_packet(n, info):
    ports = ""
    if info["sport"] != "":
        ports = f":{info['sport']} -> :{info['dport']}"
    line = (f"[{n:>4}] {info['time']} {info['proto']:<5} "
            f"{info['src']} -> {info['dst']} {ports} "
            f"len={info['length']}")
    if info["service"]:
        line += f" [{info['service']}]"
    if info["flags"]:
        line += f" flags={info['flags']}"
    print(line)
    if info["note"]:
        print(f"        note   : {info['note']}")
    if info["payload"]:
        print(f"        payload: {info['payload']}")


def handle(pkt, args):
    global packet_no
    packet_no += 1
    info = analyze(pkt, args.payload)
    stats[info["proto"]] += 1
    if info["src"] != "-":
        stats["ip:" + info["src"]] += 1

    print_packet(packet_no, info)

    if args.output:
        captured_packets.append(pkt)
    if csv_writer:
        csv_writer.writerow([
            packet_no, info["time"], info["proto"], info["src"],
            info["sport"], info["dst"], info["dport"], info["flags"],
            info["service"], info["length"], info["payload"],
        ])


def print_summary():
    print("\n" + "=" * 60)
    print(f" Summary: {packet_no} packets captured")
    print("=" * 60)
    for proto in ("TCP", "UDP", "ICMP", "ARP", "OTHER"):
        if stats[proto]:
            print(f" {proto:<6}: {stats[proto]}")
    talkers = [(k[3:], v) for k, v in stats.items() if k.startswith("ip:")]
    talkers.sort(key=lambda x: x[1], reverse=True)
    if talkers:
        print("\n Top source IPs:")
        for ip, count in talkers[:5]:
            print(f"   {ip:<40} {count}")


def parse_args():
    p = argparse.ArgumentParser(
        description="Basic Network Sniffer - CodeAlpha Task 1")
    p.add_argument("-i", "--iface", help="Interface (e.g. eth0, wlan0, Wi-Fi)")
    p.add_argument("-c", "--count", type=int, default=0,
                   help="Number of packets (0 = until Ctrl+C)")
    p.add_argument("-f", "--filter", default="",
                   help="BPF filter, e.g. 'tcp port 80', 'udp', 'icmp'")
    p.add_argument("-p", "--payload", type=int, default=60,
                   help="Payload preview bytes (default 60, 0 = hide)")
    p.add_argument("-o", "--output", help="Save packets to .pcap file")
    p.add_argument("--csv", help="Save packet summary to .csv file")
    return p.parse_args()


def main():
    global csv_file, csv_writer
    args = parse_args()

    if hasattr(os, "geteuid") and os.geteuid() != 0:
        print("[!] Root permission joiye. Run: sudo python3 sniffer.py")
        sys.exit(1)

    if args.csv:
        csv_file = open(args.csv, "w", newline="", encoding="utf-8")
        csv_writer = csv.writer(csv_file)
        csv_writer.writerow(["no", "time", "proto", "src", "sport", "dst",
                             "dport", "flags", "service", "length",
                             "payload"])

    print("[*] Sniffing shuru... (Ctrl+C thi stop)")
    if args.filter:
        print(f"[*] Filter: {args.filter}")

    try:
        sniff(iface=args.iface, filter=args.filter or None,
              prn=lambda pkt: handle(pkt, args), count=args.count,
              store=False)
    except KeyboardInterrupt:
        print("\n[*] Stopped by user.")
    except PermissionError:
        sys.exit("[!] Permission denied. Admin/root thi run karo.")
    finally:
        print_summary()
        if args.output and captured_packets:
            wrpcap(args.output, captured_packets)
            print(f"\n[+] PCAP saved: {args.output} (Wireshark ma khole)")
        if csv_file:
            csv_file.close()
            print(f"[+] CSV saved : {args.csv}")


if __name__ == "__main__":
    main()
