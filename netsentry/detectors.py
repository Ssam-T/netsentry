"""Detection rules. Each detector receives packets one by one and returns alerts."""
from collections import defaultdict, deque

from scapy.all import ARP, DNS, DNSRR, IP, TCP


def alert(pkt, rule, severity, source, detail):
    return {"time": float(pkt.time), "rule": rule, "severity": severity,
            "source": source, "detail": detail}


class PortScan:
    """One source sends SYNs to many ports of one host within a short window."""

    def __init__(self, ports=15, window=10):
        self.ports, self.window = ports, window
        self.seen = defaultdict(deque)          # (src, dst) -> (time, port)
        self.reported = set()

    def process(self, pkt):
        # flags == "S": SYN only, i.e. a new connection attempt
        if not (IP in pkt and TCP in pkt and pkt[TCP].flags == "S"):
            return []
        key, now = (pkt[IP].src, pkt[IP].dst), float(pkt.time)
        q = self.seen[key]
        q.append((now, pkt[TCP].dport))
        while now - q[0][0] > self.window:      # sliding window: drop old entries
            q.popleft()
        count = len({port for _, port in q})    # distinct ports only
        if count >= self.ports and key not in self.reported:
            self.reported.add(key)              # one alert, not one per packet
            return [alert(pkt, "port_scan", "medium", key[0],
                          f"{count} ports on {key[1]} in {self.window}s")]
        return []


class ArpSpoof:
    """An IP address that was bound to one MAC is suddenly claimed by another."""

    def __init__(self):
        self.table = {}                         # ip -> mac, our own ARP cache

    def process(self, pkt):
        if ARP not in pkt or pkt[ARP].psrc == "0.0.0.0":   # skip ARP probes
            return []
        ip, mac = pkt[ARP].psrc, pkt[ARP].hwsrc
        old = self.table.get(ip)
        self.table[ip] = mac
        if old and old != mac:
            return [alert(pkt, "arp_spoof", "high", mac,
                          f"{ip} moved from {old} to {mac}")]
        return []
class DnsSpoof:
    """Two responses to the same query give completely different addresses."""

    def __init__(self, window=5):
        self.window = window
        self.answers = {}                       # key -> (time, set of IPs)

    def process(self, pkt):
        # qr == 1 means this DNS message is a response
        if not (IP in pkt and DNS in pkt and pkt[DNS].qr == 1 and pkt[DNS].qd):
            return []
        dns = pkt[DNS]
        ips = set()
        for i in range(dns.ancount):
            rr = dns.an[i]
            if isinstance(rr, DNSRR) and rr.type == 1:      # type 1 = A record
                ips.add(rr.rdata)
        if not ips:
            return []
        name = dns.qd[0].qname.decode(errors="replace")
        # same client, same transaction ID, same name = same question
        key, now = (pkt[IP].dst, dns.id, name), float(pkt.time)
        old = self.answers.get(key)
        self.answers[key] = (now, ips)
        if old and now - old[0] <= self.window and not (ips & old[1]):
            return [alert(pkt, "dns_spoof", "high", pkt[IP].src,
                          f"{name} answered {sorted(old[1])} then {sorted(ips)}")]
        return []


class SynFlood:
    """Many SYNs toward one service, very few handshakes completed."""

    def __init__(self, syns=100, window=10, max_ack_ratio=0.2):
        self.syns, self.window, self.ratio = syns, window, max_ack_ratio
        self.events = defaultdict(deque)        # (dst, port) -> (time, is_syn)
        self.reported = set()

    def process(self, pkt):
        if not (IP in pkt and TCP in pkt):
            return []
        flags = pkt[TCP].flags
        if flags != "S" and flags != "A":
            return []
        key, now = (pkt[IP].dst, pkt[TCP].dport), float(pkt.time)
        # a bare ACK only matters for a service that has already received SYNs
        if flags == "A" and key not in self.events:
            return []
        q = self.events[key]
        q.append((now, flags == "S"))
        while now - q[0][0] > self.window:
            q.popleft()
        syn = sum(1 for _, is_syn in q if is_syn)
        ack = len(q) - syn
        # the ratio separates a flood from a busy but healthy server
        if syn >= self.syns and ack / syn <= self.ratio and key not in self.reported:
            self.reported.add(key)
            return [alert(pkt, "syn_flood", "high", pkt[IP].src,
                          f"{syn} SYN / {ack} ACK on {key[0]}:{key[1]}")]
        return []


def default_detectors():
    return [PortScan(), ArpSpoof(), DnsSpoof(), SynFlood()]