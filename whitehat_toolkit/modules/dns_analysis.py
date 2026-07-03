"""
Module DNS — Skills sources: analyzing-dns-logs-for-exfiltration,
detecting-dns-exfiltration-with-dns-query-analysis, detecting-command-and-control-over-dns
Detecte les patterns de tunneling/exfiltration DNS dans un fichier de requêtes
(format simple: une requête par ligne, ex: export de logs DNS).
"""
import re
from collections import defaultdict
from whitehat_toolkit import utils

QUERY_LINE_RE = re.compile(r"(?P<query>[a-zA-Z0-9_.\-]{4,255}\.[a-zA-Z]{2,24})")
LONG_LABEL_THRESHOLD = 50      # un label (sous-domaine) anormalement long
HIGH_ENTROPY_THRESHOLD = 3.8   # entropie élevée = encodage type base32/hex (tunneling)
MIN_QUERIES_PER_DOMAIN = 20    # volume suspect vers un même domaine parent


def _registrable_domain(fqdn: str) -> str:
    parts = fqdn.strip(".").split(".")
    return ".".join(parts[-2:]) if len(parts) >= 2 else fqdn


def analyze_dns_log(path: str) -> dict:
    """Analyse un export de requêtes DNS pour détecter tunneling/exfiltration possible."""
    queries_by_domain = defaultdict(list)
    total = 0

    with open(path, "r", errors="ignore") as f:
        for line in f:
            m = QUERY_LINE_RE.search(line)
            if not m:
                continue
            query = m.group("query").rstrip(".")
            total += 1
            domain = _registrable_domain(query)
            queries_by_domain[domain].append(query)

    suspects = []
    for domain, queries in queries_by_domain.items():
        labels = [q.split(".")[0] for q in queries]
        long_labels = [l for l in labels if len(l) >= LONG_LABEL_THRESHOLD]
        high_entropy_labels = [
            l for l in labels
            if len(l) >= 16 and utils.shannon_entropy(l.encode()) >= HIGH_ENTROPY_THRESHOLD
        ]
        if len(queries) >= MIN_QUERIES_PER_DOMAIN or long_labels or high_entropy_labels:
            suspects.append({
                "domain": domain,
                "total_queries": len(queries),
                "long_subdomains_count": len(long_labels),
                "high_entropy_subdomains_count": len(high_entropy_labels),
                "sample_queries": sorted(set(queries))[:5],
            })

    suspects.sort(key=lambda s: (-s["high_entropy_subdomains_count"], -s["total_queries"]))
    return {
        "total_queries_parsed": total,
        "distinct_domains": len(queries_by_domain),
        "tunneling_exfiltration_suspects": suspects,
    }
