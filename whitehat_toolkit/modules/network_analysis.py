"""
Module Réseau — Skills sources: analyzing-network-traffic-with-wireshark,
detecting-arp-poisoning-in-network-traffic, detecting-beaconing-patterns-with-zeek,
analyzing-network-packets-with-scapy

Nécessite scapy (pip install scapy) et privilèges suffisants pour lire un .pcap (lecture seule = pas de root requis).
"""
from collections import Counter, defaultdict

try:
    from scapy.all import rdpcap, IP, TCP, UDP, ARP
    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False


def analyze_pcap(path: str, beacon_tolerance_sec: float = 2.0) -> dict:
    """Analyse statique d'un fichier pcap : volumétrie, top talkers, ARP poisoning, beaconing."""
    if not SCAPY_AVAILABLE:
        return {"error": "scapy n'est pas installé (pip install scapy)"}

    packets = rdpcap(path)
    proto_counter = Counter()
    talkers = Counter()
    arp_map = defaultdict(set)
    conn_timestamps = defaultdict(list)

    for pkt in packets:
        if IP in pkt:
            src, dst = pkt[IP].src, pkt[IP].dst
            talkers[src] += 1
            if TCP in pkt:
                proto_counter["TCP"] += 1
                conn_timestamps[(src, dst, pkt[TCP].dport)].append(float(pkt.time))
            elif UDP in pkt:
                proto_counter["UDP"] += 1
            else:
                proto_counter["IP-other"] += 1
        if ARP in pkt and pkt[ARP].op == 2:  # is-at (réponse ARP)
            arp_map[pkt[ARP].psrc].add(pkt[ARP].hwsrc)

    arp_poisoning_suspects = {
        ip: list(macs) for ip, macs in arp_map.items() if len(macs) > 1
    }

    # Détection de beaconing : connexions répétées à intervalle ~constant vers la même destination
    beacons = []
    for (src, dst, dport), times in conn_timestamps.items():
        if len(times) < 4:
            continue
        times.sort()
        intervals = [t2 - t1 for t1, t2 in zip(times, times[1:])]
        avg = sum(intervals) / len(intervals)
        if avg <= 0:
            continue
        variance = sum((i - avg) ** 2 for i in intervals) / len(intervals)
        stddev = variance ** 0.5
        if stddev < beacon_tolerance_sec and len(times) >= 5:
            beacons.append({
                "src": src, "dst": dst, "dport": dport,
                "occurrences": len(times), "avg_interval_sec": round(avg, 2),
                "stddev_sec": round(stddev, 2),
            })

    return {
        "total_packets": len(packets),
        "protocol_breakdown": dict(proto_counter),
        "top_talkers": talkers.most_common(10),
        "arp_poisoning_suspects": arp_poisoning_suspects,
        "possible_beaconing": beacons,
    }
