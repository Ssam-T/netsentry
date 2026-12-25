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