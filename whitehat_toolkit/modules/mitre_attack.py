"""
Module MITRE ATT&CK — Skills sources: analyzing-cyber-kill-chain,
analyzing-threat-actor-ttps-with-mitre-attack, analyzing-threat-actor-ttps-with-mitre-navigator
Mappe des mots-clés détectés dans les autres modules vers des techniques ATT&CK connues,
pour faciliter la rédaction de rapports structurés.
"""

# (mot-clé à chercher en minuscule -> (ID technique, nom))
TECHNIQUE_HINTS = [
    ("failed password", ("T1110", "Brute Force")),
    ("invalid user", ("T1110", "Brute Force")),
    ("powershell", ("T1059.001", "Command and Scripting Interpreter: PowerShell")),
    ("mimikatz", ("T1003", "OS Credential Dumping")),
    ("lsass", ("T1003.001", "OS Credential Dumping: LSASS Memory")),
    ("golden ticket", ("T1558.001", "Steal or Forge Kerberos Tickets: Golden Ticket")),
    ("kerberoast", ("T1558.003", "Steal or Forge Kerberos Tickets: Kerberoasting")),
    ("pass the hash", ("T1550.002", "Use Alternate Authentication Material: Pass the Hash")),
    ("pass the ticket", ("T1550.003", "Use Alternate Authentication Material: Pass the Ticket")),
    ("dcsync", ("T1003.006", "OS Credential Dumping: DCSync")),
    ("beaconing", ("T1071", "Application Layer Protocol (C2)")),
    ("possible beaconing", ("T1071", "Application Layer Protocol (C2)")),
    ("dns tunneling", ("T1071.004", "Application Layer Protocol: DNS")),
    ("exfiltration", ("T1048", "Exfiltration Over Alternative Protocol")),
    ("arp poisoning", ("T1557.002", "Adversary-in-the-Middle: ARP Cache Poisoning")),
    ("phishing", ("T1566", "Phishing")),
    ("reply-to", ("T1566.002", "Phishing: Spearphishing Link")),
    ("packed", ("T1027.002", "Obfuscated Files or Information: Software Packing")),
    ("likely_packed", ("T1027.002", "Obfuscated Files or Information: Software Packing")),
    ("rundll32", ("T1218.011", "System Binary Proxy Execution: Rundll32")),
    ("regsvr32", ("T1218.010", "System Binary Proxy Execution: Regsvr32")),
    ("wscript", ("T1059.005", "Command and Scripting Interpreter: VBScript")),
    ("scheduled task", ("T1053.005", "Scheduled Task/Job: Scheduled Task")),
    ("createremotethread", ("T1055", "Process Injection")),
    ("virtualalloc", ("T1055", "Process Injection")),
    ("scan", ("T1595", "Active Scanning")),
    ("brute force", ("T1110", "Brute Force")),
]


def map_findings_to_attack(findings_text: str) -> list:
    """Prend du texte libre (ex: liste de 'findings' concaténés) et retourne les techniques ATT&CK matchées."""
    text_lower = findings_text.lower()
    matched = {}
    for hint, (tid, name) in TECHNIQUE_HINTS:
        if hint in text_lower:
            matched[tid] = name
    return [{"technique_id": tid, "technique_name": name,
             "url": f"https://attack.mitre.org/techniques/{tid.replace('.', '/')}/"}
            for tid, name in sorted(matched.items())]


def summarize_report_dict(sections: dict) -> list:
    """Convertit un dict de sections de rapport (str/dict/list) en texte et mappe vers ATT&CK."""
    import json
    blob = json.dumps(sections, ensure_ascii=False, default=str).lower()
    return map_findings_to_attack(blob)
