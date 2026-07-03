"""Fonctions utilitaires partagées : extraction d'IOC, hashing, entropie."""
import re
import math
import hashlib
import ipaddress
from collections import Counter

IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1\d{2}|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d{2}|[1-9]?\d)\b")
DOMAIN_RE = re.compile(r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,24}\b")
URL_RE = re.compile(r"\bhxxps?://\S+\b|\bhttps?://\S+\b", re.IGNORECASE)
MD5_RE = re.compile(r"\b[a-fA-F0-9]{32}\b")
SHA1_RE = re.compile(r"\b[a-fA-F0-9]{40}\b")
SHA256_RE = re.compile(r"\b[a-fA-F0-9]{64}\b")
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")


def extract_iocs(text: str) -> dict:
    """Extrait IPs, domaines, URLs, hashes et emails d'un texte libre."""
    return {
        "ipv4": sorted(set(IPV4_RE.findall(text))),
        "domains": sorted(set(d for d in DOMAIN_RE.findall(text) if not IPV4_RE.fullmatch(d))),
        "urls": sorted(set(URL_RE.findall(text))),
        "md5": sorted(set(MD5_RE.findall(text))),
        "sha1": sorted(set(SHA1_RE.findall(text))),
        "sha256": sorted(set(SHA256_RE.findall(text))),
        "emails": sorted(set(EMAIL_RE.findall(text))),
    }


def defang(ioc: str) -> str:
    """Neutralise un IOC pour partage sûr (ex: 1.2.3.4 -> 1[.]2[.]3[.]4)."""
    out = ioc.replace("http://", "hxxp://").replace("https://", "hxxps://")
    out = out.replace(".", "[.]")
    return out


def refang(ioc: str) -> str:
    """Inverse l'opération de defanging."""
    out = ioc.replace("hxxp://", "http://").replace("hxxps://", "https://")
    out = out.replace("[.]", ".").replace("(.)", ".")
    return out


def is_private_ip(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_private
    except ValueError:
        return False


def file_hashes(path: str) -> dict:
    """Calcule MD5/SHA1/SHA256 d'un fichier (lecture par blocs, gère les gros fichiers)."""
    md5, sha1, sha256 = hashlib.md5(), hashlib.sha1(), hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            md5.update(chunk)
            sha1.update(chunk)
            sha256.update(chunk)
    return {"md5": md5.hexdigest(), "sha1": sha1.hexdigest(), "sha256": sha256.hexdigest()}


def shannon_entropy(data: bytes) -> float:
    """Entropie de Shannon (0-8). >7.2 suggère compression/chiffrement/packing."""
    if not data:
        return 0.0
    counts = Counter(data)
    length = len(data)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def extract_strings(data: bytes, min_len: int = 5) -> list:
    """Extrait les chaines ASCII imprimables (équivalent de l'utilitaire `strings`)."""
    pattern = re.compile(rb"[\x20-\x7e]{%d,}" % min_len)
    return [m.decode("ascii", errors="ignore") for m in pattern.findall(data)]
