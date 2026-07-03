"""
Module IOC — Skills sources: collecting-indicators-of-compromise,
analyzing-indicators-of-compromise, automating-ioc-enrichment,
building-ioc-defanging-and-sharing-pipeline, analyzing-threat-intelligence-feeds
"""
from whitehat_toolkit import utils
from whitehat_toolkit import config

try:
    import requests
except ImportError:
    requests = None


def analyze_text(text: str) -> dict:
    """Extrait et classe tous les IOC trouvés dans un texte (rapport, log, email...)."""
    iocs = utils.extract_iocs(text)
    iocs["ipv4_private"] = [ip for ip in iocs["ipv4"] if utils.is_private_ip(ip)]
    iocs["ipv4_public"] = [ip for ip in iocs["ipv4"] if not utils.is_private_ip(ip)]
    return iocs


def defang_all(iocs: dict) -> dict:
    """Defangue toutes les valeurs d'un dict d'IOC pour partage sûr en rapport."""
    out = {}
    for key, values in iocs.items():
        if isinstance(values, list):
            out[key] = [utils.defang(v) for v in values]
    return out


def enrich_ip_abuseipdb(ip: str) -> dict:
    """Interroge AbuseIPDB (nécessite ABUSEIPDB_API_KEY). Retourne un dict d'erreur si indisponible."""
    if not requests:
        return {"error": "le paquet 'requests' n'est pas installé (pip install requests)"}
    if not config.ABUSEIPDB_API_KEY:
        return {"error": "ABUSEIPDB_API_KEY non défini dans l'environnement"}
    try:
        resp = requests.get(
            "https://api.abuseipdb.com/api/v2/check",
            params={"ipAddress": ip, "maxAgeInDays": 90},
            headers={"Key": config.ABUSEIPDB_API_KEY, "Accept": "application/json"},
            timeout=10,
        )
        resp.raise_for_status()
        data = resp.json().get("data", {})
        return {
            "ip": ip,
            "abuse_score": data.get("abuseConfidenceScore"),
            "country": data.get("countryCode"),
            "isp": data.get("isp"),
            "total_reports": data.get("totalReports"),
        }
    except Exception as e:
        return {"error": str(e)}


def enrich_hash_virustotal(file_hash: str) -> dict:
    """Interroge VirusTotal pour un hash de fichier (nécessite VT_API_KEY)."""
    if not requests:
        return {"error": "le paquet 'requests' n'est pas installé (pip install requests)"}
    if not config.VT_API_KEY:
        return {"error": "VT_API_KEY non défini dans l'environnement"}
    try:
        resp = requests.get(
            f"https://www.virustotal.com/api/v3/files/{file_hash}",
            headers={"x-apikey": config.VT_API_KEY},
            timeout=15,
        )
        if resp.status_code == 404:
            return {"hash": file_hash, "found": False}
        resp.raise_for_status()
        stats = resp.json()["data"]["attributes"]["last_analysis_stats"]
        return {"hash": file_hash, "found": True, "stats": stats}
    except Exception as e:
        return {"error": str(e)}
