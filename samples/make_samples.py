"""Builds a fake attack capture. Nothing is sent on the network."""
from pathlib import Path

from scapy.all import ARP, DNS, DNSQR, DNSRR, IP, TCP, UDP, Ether, wrpcap


def at(pkt, t):
    pkt.time = 1_700_000_000 + t          # fixed timestamps = repeatable tests
    return pkt


def port_scan():                          # one host, 30 ports in 1.5 s
    return [at(Ether() / IP(src="10.0.0.66", dst="10.0.0.5") /
               TCP(dport=p, flags="S"), p * 0.05) for p in range(1, 31)]


def arp_spoof():                          # gateway IP changes MAC
    def reply(mac, t):
        return at(Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(op=2, psrc="10.0.0.1", hwsrc=mac), t)
    return [reply("aa:aa:aa:aa:aa:01", 20), reply("bb:bb:bb:bb:bb:66", 21)]


def dns_spoof():                          # two different answers, same query
    def reply(ip, t):
        return at(Ether() / IP(src="10.0.0.1", dst="10.0.0.5") / UDP(sport=53, dport=5353) /
                  DNS(id=42, qr=1, qd=DNSQR(qname="bank.example"),
                      an=DNSRR(rrname="bank.example", rdata=ip)), t)
    return [reply("10.0.0.66", 30), reply("93.184.216.34", 30.2)]


def syn_flood():                          # 150 SYNs, no handshake completed
    return [at(Ether() / IP(src=f"10.0.1.{i % 250 + 1}", dst="10.0.0.5") /
               TCP(sport=1024 + i, dport=80, flags="S"), 40 + i * 0.01) for i in range(150)]


if __name__ == "__main__":
    packets = port_scan() + arp_spoof() + dns_spoof() + syn_flood()
    target = Path(__file__).with_name("attacks.pcap")
    wrpcap(str(target), packets)
    print(f"wrote {len(packets)} packets to {target}")