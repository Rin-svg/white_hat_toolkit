"""
Module OSINT passif — Skills sources: collecting-open-source-intelligence,
conducting-external-reconnaissance-with-osint, analyzing-certificate-transparency-for-phishing,
analyzing-typosquatting-domains-with-dnstwist
Toutes les méthodes ici sont PASSIVES (aucune requête envoyée à la cible elle-même) :
elles interrogent des bases publiques tierces (certificate transparency).
"""
try:
    import requests
except ImportError:
    requests = None


def enumerate_subdomains_crtsh(domain: str, timeout: float = 15.0) -> dict:
    """Énumère les sous-domaines connus via Certificate Transparency (crt.sh) — 100% passif."""
    if not requests:
        return {"error": "le paquet 'requests' n'est pas installé (pip install requests)"}
    try:
        resp = requests.get(f"https://crt.sh/?q=%25.{domain}&output=json", timeout=timeout)
        resp.raise_for_status()
        data = resp.json()
    except Exception as e:
        return {"error": str(e)}

    subdomains = set()
    for entry in data:
        name_value = entry.get("name_value", "")
        for name in name_value.split("\n"):
            name = name.strip().lower()
            if name and not name.startswith("*."):
                subdomains.add(name)

    return {
        "domain": domain,
        "subdomains_found": sorted(subdomains),
        "count": len(subdomains),
        "source": "crt.sh (Certificate Transparency logs)",
    }


def generate_typosquat_candidates(domain: str, max_candidates: int = 60) -> list:
    """Génère des variantes typosquattées plausibles d'un domaine (à vérifier ensuite manuellement)."""
    if "." not in domain:
        return []
    name, _, tld = domain.partition(".")
    candidates = set()
    keyboard_neighbors = {
        "a": "qsz", "b": "vn", "c": "xv", "d": "sf", "e": "wr", "f": "dg",
        "g": "fh", "h": "gj", "i": "ou", "j": "hk", "k": "jl", "l": "k",
        "m": "n", "n": "bm", "o": "ip", "p": "o", "q": "wa", "r": "et",
        "s": "ad", "t": "ry", "u": "yi", "v": "cb", "w": "qe", "x": "zc",
        "y": "tu", "z": "xs",
    }
    # Omission
    for i in range(len(name)):
        candidates.add(name[:i] + name[i + 1:])
    # Substitution clavier adjacent
    for i, ch in enumerate(name):
        for neighbor in keyboard_neighbors.get(ch, ""):
            candidates.add(name[:i] + neighbor + name[i + 1:])
    # Duplication de caractère
    for i, ch in enumerate(name):
        candidates.add(name[:i] + ch + ch + name[i:])
    # Transposition
    for i in range(len(name) - 1):
        lst = list(name)
        lst[i], lst[i + 1] = lst[i + 1], lst[i]
        candidates.add("".join(lst))
    # TLD alternatifs courants
    for alt_tld in ("com", "net", "org", "info", "co", "io"):
        if alt_tld != tld:
            candidates.add(f"{name}.{alt_tld}")

    candidates.discard(name)
    full = sorted({f"{c}.{tld}" if "." not in c else c for c in candidates})
    return full[:max_candidates]
