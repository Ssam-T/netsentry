import pytest
from scapy.all import IP, TCP, Ether

from netsentry.detectors import ArpSpoof, DnsSpoof, PortScan, SynFlood
from samples.make_samples import arp_spoof, at, dns_spoof, port_scan, syn_flood


def run(detector, packets):
    # serialise and re-parse, so packets look like ones read from a capture
    alerts = []
    for p in packets:
        q = Ether(bytes(p))
        q.time = p.time
        alerts += detector.process(q)
    return alerts


@pytest.mark.parametrize("detector, packets, rule", [
    (PortScan(), port_scan(), "port_scan"),
    (ArpSpoof(), arp_spoof(), "arp_spoof"),
    (DnsSpoof(), dns_spoof(), "dns_spoof"),
    (SynFlood(), syn_flood(), "syn_flood"),
])
def test_attack_detected_once(detector, packets, rule):
    assert [a["rule"] for a in run(detector, packets)] == [rule]


# negative tests: normal traffic must stay silent
def test_few_ports_is_not_a_scan():
    assert run(PortScan(), port_scan()[:5]) == []


def test_completed_handshakes_are_not_a_flood():
    packets = []
    for i in range(150):
        for flags in ("S", "A"):
            packets.append(at(Ether() / IP(src="10.0.0.7", dst="10.0.0.5") /
                              TCP(sport=1024 + i, dport=80, flags=flags), i * 0.01))
    assert run(SynFlood(), packets) == []