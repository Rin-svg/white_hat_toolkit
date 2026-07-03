"""
Module Recon autorisée — Skills sources: conducting-network-penetration-test,
conducting-internal-network-penetration-test (volet reconnaissance uniquement)

GARDE-FOU ÉTHIQUE/LÉGAL :
Ce module ne scanne QUE des cibles explicitement listées dans un fichier de périmètre
(scope file) fourni par l'utilisateur, et exige une confirmation interactive avant
tout scan. Chaque exécution est journalisée (horodatage, cible, opérateur) dans un
fichier d'audit. Aucune fonction d'exploitation n'est incluse : ce module fait
uniquement de la découverte de ports ouverts + récupération de bannière (lecture
passive), équivalent à un `nmap -sT --top-ports` basique.

Utilisation strictement réservée aux tests autorisés par écrit (contrat de pentest,
bug bounty avec périmètre défini, ou votre propre lab).
"""
import socket
import datetime
from whitehat_toolkit import config

COMMON_PORTS = [21, 22, 23, 25, 53, 80, 110, 139, 143, 443, 445, 3306, 3389, 8080, 8443]


def load_scope(scope_path: str) -> set:
    """Charge la liste des cibles autorisées (une IP/hostname par ligne, '#' = commentaire)."""
    targets = set()
    with open(scope_path) as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith("#"):
                targets.add(line)
    return targets


def _audit_log(target: str, ports: list, operator: str = "unknown"):
    with open(config.AUDIT_LOG_PATH, "a") as f:
        f.write(f"{datetime.datetime.utcnow().isoformat()}Z | scan | target={target} | "
                f"ports={ports} | operator={operator}\n")


def scan_target(target: str, scope_path: str, ports: list = None,
                 timeout: float = 1.0, operator: str = "unknown",
                 confirmed: bool = False) -> dict:
    """
    Scan de découverte TCP-connect + bannière sur une cible.
    Refuse de scanner toute cible absente du fichier de scope, et exige confirmed=True
    (le CLI demande confirmation interactive avant de passer confirmed=True).
    """
    scope = load_scope(scope_path)
    if target not in scope:
        return {"error": f"Cible '{target}' absente du fichier de scope '{scope_path}'. "
                          f"Scan refusé. Ajoute-la explicitement si tu es autorisé."}
    if not confirmed:
        return {"error": "Scan non confirmé. Relance avec confirmation explicite (voir CLI)."}

    ports = ports or COMMON_PORTS
    _audit_log(target, ports, operator)

    open_ports = []
    for port in ports:
        try:
            with socket.create_connection((target, port), timeout=timeout) as sock:
                banner = ""
                try:
                    sock.settimeout(timeout)
                    banner = sock.recv(128).decode(errors="ignore").strip()
                except Exception:
                    pass
                open_ports.append({"port": port, "banner": banner})
        except (socket.timeout, ConnectionRefusedError, OSError):
            continue

    return {
        "target": target,
        "scanned_ports": ports,
        "open_ports": open_ports,
        "scanned_at_utc": datetime.datetime.utcnow().isoformat() + "Z",
    }
