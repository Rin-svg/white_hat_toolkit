# WhiteHat Toolkit

Boîte à outils Python modulaire pour analyste SOC / étudiant en cybersécurité, regroupant
les capacités défensives les plus utiles issues de la collection **Anthropic Cybersecurity
Skills v1.2.0** : analyse d'IOC, détection dans les logs, analyse réseau (pcap), détection
de phishing/BEC, triage statique de fichiers suspects, DNS, sécurité web, OSINT passif,
scan de secrets, mapping MITRE ATT&CK, reconnaissance **autorisée**, et un **assistant IA
propulsé par l'API Claude**. Interface graphique façon "terminal Matrix" incluse.

> ⚠️ **Cadre d'usage** : cet outil est conçu pour de la défense (forensics, threat intel,
> détection) et pour de la reconnaissance dans un cadre **légal et autorisé par écrit**
> (pentest sous contrat, bug bounty avec périmètre défini, lab personnel). Toute utilisation
> contre des systèmes sans autorisation explicite est illégale dans la quasi-totalité des
> juridictions, y compris au Cameroun (loi n°2010/012 relative à la cybersécurité et à la
> cybercriminalité).

## Installation

```bash
python3 -m venv venv
source venv/bin/activate          # Windows : venv\Scripts\activate
pip install -r requirements.txt
```

`scapy` n'est requis que pour le module `pcap`. `customtkinter` n'est requis que pour
l'interface graphique (`gui.py`). `anthropic` n'est requis que pour l'assistant IA.
Tous les autres modules fonctionnent avec la seule bibliothèque standard de Python
(+ `requests` pour les enrichissements en ligne).

## Deux façons d'utiliser l'outil

### 1. Interface graphique "Matrix" (recommandé)
```bash
echo 'export ANTHROPIC_API_KEY="sk-ant-ta-cle-ici"' >> ~/.bashrc
source ~/.bashrc
python3 gui.py
```
Terminal noir, texte vert, pluie de caractères animée en en-tête — familier à toute
personne ayant déjà utilisé Kali/Burp/un terminal hacker. Chaque bouton de la barre
latérale lance un module ; les résultats de toutes les analyses de la session sont
gardés en mémoire pour générer un rapport consolidé ou un résumé IA à la fin.

### 2. Ligne de commande (scriptable / automatisation)
Voir la section "Utilisation CLI" plus bas.

## Configuration de l'assistant IA (API Claude)

```bash
export ANTHROPIC_API_KEY="ta_cle_api"
export CLAUDE_MODEL="claude-sonnet-5"     # optionnel, ce modèle est utilisé par défaut
```
L'assistant IA (`ai_assistant.py`) reste strictement dans un rôle défensif/pédagogique :
il résume des résultats d'analyse, suggère des prochaines étapes d'investigation, et
explique des IOC — il n'aide jamais à construire une attaque. Ne commite jamais ta clé
API dans le code ou sur GitHub.

## Modules et skills sources

| Commande CLI | Module | Skills d'origine (archive) |
|---|---|---|
| `ioc` | `ioc_analysis.py` | collecting/analyzing-indicators-of-compromise, automating-ioc-enrichment, building-ioc-defanging-and-sharing-pipeline |
| `logs` | `log_analysis.py` | analyzing-linux-audit-logs-for-intrusion, analyzing-web-server-logs-for-intrusion, detecting-rdp-brute-force-attacks |
| `pcap` | `network_analysis.py` | analyzing-network-traffic-with-wireshark, analyzing-network-packets-with-scapy, detecting-arp-poisoning-in-network-traffic, detecting-beaconing-patterns-with-zeek |
| `email` | `email_phishing.py` | analyzing-email-headers-for-phishing-investigation, detecting-business-email-compromise, detecting-email-forwarding-rules-attack |
| `triage` | `malware_triage.py` | analyzing-indicators-of-compromise, analyzing-packed-malware-with-upx-unpacker, analyzing-pdf-malware-with-pdfid |
| `recon` | `recon.py` | conducting-network-penetration-test, conducting-internal-network-penetration-test (volet découverte uniquement, sans exploitation) |
| `dns` | `dns_analysis.py` | analyzing-dns-logs-for-exfiltration, detecting-dns-exfiltration-with-dns-query-analysis, detecting-command-and-control-over-dns |
| `web` / `jwt` | `web_security.py` | conducting-api-security-testing (volet passif), detecting-api-enumeration-attacks |
| `osint` | `osint.py` | collecting-open-source-intelligence, analyzing-certificate-transparency-for-phishing, analyzing-typosquatting-domains-with-dnstwist |
| `secrets` | `secrets_scan.py` | detecting-aws-credential-exposure-with-trufflehog, building-devsecops-pipeline-with-gitlab-ci |
| `decode` | `encode_decode.py` | utilitaire transverse (analyse de payloads obfusqués) |
| `attack` | `mitre_attack.py` | analyzing-cyber-kill-chain, analyzing-threat-actor-ttps-with-mitre-attack |
| `ai` | `ai_assistant.py` | intégration API Claude (Anthropic) — résumé, priorisation, pédagogie |
| `report` | `report.py` | building-incident-response-playbook, building-malware-incident-communication-template |

## Utilisation CLI

### Analyser des IOC dans un texte/rapport
```bash
python3 -m whitehat_toolkit.cli ioc --file rapport_threat_intel.txt --defang
```

### Détecter du brute force SSH dans un log
```bash
python3 -m whitehat_toolkit.cli logs /var/log/auth.log --type ssh --threshold 5
```

### Détecter un comportement de scan dans un access log web
```bash
python3 -m whitehat_toolkit.cli logs access.log --type web --threshold 10
```

### Analyser un fichier pcap (nécessite scapy)
```bash
python3 -m whitehat_toolkit.cli pcap capture.pcap
```

### Analyser un email suspect (.eml)
```bash
python3 -m whitehat_toolkit.cli email message_suspect.eml
```

### Triage statique d'un fichier suspect
```bash
python3 -m whitehat_toolkit.cli triage echantillon_suspect.bin
```
Toujours manipuler un échantillon suspect dans une VM isolée, jamais sur la machine hôte.

### Détecter tunneling/exfiltration DNS
```bash
python3 -m whitehat_toolkit.cli dns export_requetes_dns.log
```

### Vérifier les en-têtes de sécurité HTTP d'un site (passif)
```bash
python3 -m whitehat_toolkit.cli web https://example.com
```

### Décoder un JWT (inspection, sans vérification de signature)
```bash
python3 -m whitehat_toolkit.cli jwt "eyJhbGciOi..."
```

### OSINT passif : sous-domaines via Certificate Transparency
```bash
python3 -m whitehat_toolkit.cli osint example.com
python3 -m whitehat_toolkit.cli osint example.com --typosquat   # variantes typosquattées
```

### Scanner un dossier de code à la recherche de secrets exposés
```bash
python3 -m whitehat_toolkit.cli secrets ./mon-projet
```

### Décoder des payloads obfusqués (base64/hex/URL imbriqués)
```bash
python3 -m whitehat_toolkit.cli decode "aGVsbG8gd29ybGQ="
```

### Mapper des findings vers MITRE ATT&CK
```bash
echo "Failed password brute force puis PowerShell puis mimikatz" | python3 -m whitehat_toolkit.cli attack
```

### Assistant IA (API Claude)
```bash
python3 -m whitehat_toolkit.cli ai --prompt "Explique-moi ce qu'est le Kerberoasting"
```

### Reconnaissance réseau autorisée
```bash
echo "192.168.56.10" > scope.txt   # liste des cibles que tu es autorisé à scanner
python3 -m whitehat_toolkit.cli recon 192.168.56.10 --scope scope.txt --operator "Yu"
```
Le scan est **refusé** si la cible n'est pas dans `scope.txt`, et une confirmation
interactive explicite est exigée. Chaque scan est journalisé dans `whitehat_audit.log`.

### Générer un rapport consolidé multi-sources (avec mapping ATT&CK + résumé IA)
```bash
python3 -m whitehat_toolkit.cli report \
  --ioc-file rapport.txt --ssh-log auth.log --eml phishing.eml \
  --dns-log dns.log --secrets-path ./code \
  --ai-summary \
  --output rapport_final.md
```

## Variables d'environnement

```bash
export ABUSEIPDB_API_KEY="ta_cle"       # enrichissement IP (module ioc)
export VT_API_KEY="ta_cle_virustotal"   # enrichissement hash (module ioc)
export ANTHROPIC_API_KEY="ta_cle"       # assistant IA (module ai)
export CLAUDE_MODEL="claude-sonnet-5"   # optionnel
```
Ne jamais committer ces clés dans le code ou sur GitHub. Le module `secrets` de cette
même toolkit peut t'aider à vérifier que tu ne l'as pas fait par erreur.

## Limites assumées
- Le module `recon` ne fait que de la découverte (ports ouverts + bannière), aucune
  exploitation. C'est volontaire : ce projet reste un outil défensif/pédagogique.
- L'analyse de fichiers suspects est **statique uniquement** (pas de sandbox d'exécution).
- Les modules OSINT/web sont **passifs** : aucune requête intrusive n'est envoyée à la cible
  elle-même (crt.sh interroge une base tierce publique, `web` ne fait qu'un GET standard).
- Les modules d'enrichissement (`AbuseIPDB`, `VirusTotal`, Claude) nécessitent tes propres
  clés API.

## Architecture
```
whitehat_toolkit/
├── cli.py              # interface ligne de commande
├── config.py            # lecture des clés API depuis l'environnement
├── utils.py             # fonctions partagées (extraction IOC, hashing, entropie...)
└── modules/
    ├── ioc_analysis.py
    ├── log_analysis.py
    ├── network_analysis.py
    ├── email_phishing.py
    ├── malware_triage.py
    ├── recon.py
    ├── dns_analysis.py
    ├── web_security.py
    ├── osint.py
    ├── secrets_scan.py
    ├── encode_decode.py
    ├── mitre_attack.py
    ├── ai_assistant.py
    └── report.py
gui.py                   # interface graphique "Matrix" (customtkinter)
```
Un fichier = un module. Pour ajouter une capacité basée sur une skill de l'archive
originale (~750 skills disponibles), crée un nouveau fichier dans `modules/` suivant
le même patron (fonctions pures qui retournent des dict/list), puis ajoute une commande
dans `cli.py` et un bouton dans `gui.py`.
