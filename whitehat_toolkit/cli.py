#!/usr/bin/env python3
"""
WhiteHat Toolkit — boîte à outils défensive modulaire pour analystes SOC / étudiants en cybersécurité.

USAGE ÉTHIQUE UNIQUEMENT : ce programme est conçu pour l'analyse défensive (forensics,
threat intel, détection) et la reconnaissance AUTORISÉE dans le cadre légal d'un pentest
sous contrat ou d'un lab personnel. Toute utilisation contre des systèmes sans autorisation
écrite explicite est illégale dans la quasi-totalité des juridictions.
"""
import argparse
import sys
import json

from whitehat_toolkit.modules import ioc_analysis, log_analysis, network_analysis
from whitehat_toolkit.modules import email_phishing, malware_triage, recon, report
from whitehat_toolkit.modules import dns_analysis, web_security, osint, mitre_attack
from whitehat_toolkit.modules import secrets_scan, encode_decode, ai_assistant

BANNER = """
============================================================
 WhiteHat Toolkit v1.0 - Boite a outils defensive
 A utiliser uniquement dans un cadre legal et autorise.
============================================================
"""


def cmd_ioc(args):
    text = open(args.file, encoding="utf-8", errors="ignore").read() if args.file else sys.stdin.read()
    result = ioc_analysis.analyze_text(text)
    if args.defang:
        result = ioc_analysis.defang_all(result)
    print(json.dumps(result, indent=2, ensure_ascii=False))


def cmd_logs(args):
    if args.type == "ssh":
        result = log_analysis.analyze_ssh_auth_log(args.file, args.threshold)
    else:
        result = log_analysis.analyze_web_access_log(args.file, args.threshold)
    print(json.dumps(result, indent=2, ensure_ascii=False))


def cmd_pcap(args):
    result = network_analysis.analyze_pcap(args.file)
    print(json.dumps(result, indent=2, ensure_ascii=False, default=str))


def cmd_email(args):
    result = email_phishing.analyze_eml(args.file)
    print(json.dumps(result, indent=2, ensure_ascii=False))


def cmd_triage(args):
    result = malware_triage.triage_file(args.file)
    print(json.dumps(result, indent=2, ensure_ascii=False))


def cmd_recon(args):
    print(BANNER)
    print(f"Cible demandée : {args.target}")
    print(f"Fichier de scope : {args.scope}")
    print("Ce scan ne sera exécuté QUE si la cible figure dans le fichier de scope.")
    answer = input("Confirmer le scan (taper exactement 'JE CONFIRME ÊTRE AUTORISÉ'): ")
    confirmed = answer.strip() == "JE CONFIRME ÊTRE AUTORISÉ"
    if not confirmed:
        print("Scan annulé : confirmation non reçue.")
        return
    result = recon.scan_target(args.target, args.scope, operator=args.operator, confirmed=True)
    print(json.dumps(result, indent=2, ensure_ascii=False))


def cmd_dns(args):
    print(json.dumps(dns_analysis.analyze_dns_log(args.file), indent=2, ensure_ascii=False))


def cmd_web(args):
    print(json.dumps(web_security.check_security_headers(args.url), indent=2, ensure_ascii=False))


def cmd_jwt(args):
    print(json.dumps(web_security.decode_jwt(args.token), indent=2, ensure_ascii=False))


def cmd_osint(args):
    if args.typosquat:
        print(json.dumps(osint.generate_typosquat_candidates(args.domain), indent=2, ensure_ascii=False))
    else:
        print(json.dumps(osint.enumerate_subdomains_crtsh(args.domain), indent=2, ensure_ascii=False))


def cmd_secrets(args):
    print(json.dumps(secrets_scan.scan_path(args.path), indent=2, ensure_ascii=False))


def cmd_decode(args):
    print(json.dumps(encode_decode.auto_decode(args.data), indent=2, ensure_ascii=False))


def cmd_attack(args):
    text = open(args.file, encoding="utf-8", errors="ignore").read() if args.file else sys.stdin.read()
    print(json.dumps(mitre_attack.map_findings_to_attack(text), indent=2, ensure_ascii=False))


def cmd_ai(args):
    if not args.prompt:
        print("Fournis --prompt 'ta question'")
        return
    result = ai_assistant.ask(args.prompt)
    print(json.dumps(result, indent=2, ensure_ascii=False))


def cmd_full_report(args):
    sections = {}
    if args.ioc_file:
        sections["Analyse IOC"] = ioc_analysis.analyze_text(
            open(args.ioc_file, encoding="utf-8", errors="ignore").read())
    if args.ssh_log:
        sections["Logs SSH - Brute force"] = log_analysis.analyze_ssh_auth_log(args.ssh_log)
    if args.web_log:
        sections["Logs Web - Scan/Recon"] = log_analysis.analyze_web_access_log(args.web_log)
    if args.pcap:
        sections["Analyse PCAP"] = network_analysis.analyze_pcap(args.pcap)
    if args.eml:
        sections["Analyse Email/Phishing"] = email_phishing.analyze_eml(args.eml)
    if args.sample:
        sections["Triage fichier suspect"] = malware_triage.triage_file(args.sample)
    if args.dns_log:
        sections["Analyse DNS - Exfiltration/Tunneling"] = dns_analysis.analyze_dns_log(args.dns_log)
    if args.secrets_path:
        sections["Scan de secrets exposés"] = secrets_scan.scan_path(args.secrets_path)

    if not sections:
        print("Aucune source fournie. Utilise --ioc-file, --ssh-log, --web-log, --pcap, --eml, --sample, "
              "--dns-log ou --secrets-path.")
        return

    sections["Techniques MITRE ATT&CK identifiées"] = mitre_attack.summarize_report_dict(sections)

    if args.ai_summary:
        ai_result = ai_assistant.summarize_findings(sections)
        sections["Résumé IA (Claude)"] = ai_result

    content = report.render_markdown("Rapport d'analyse WhiteHat Toolkit", sections)
    report.save_report(content, args.output)
    print(f"Rapport généré : {args.output}")


def build_parser():
    p = argparse.ArgumentParser(prog="whitehat-toolkit", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="command", required=True)

    p_ioc = sub.add_parser("ioc", help="Extraire/defanguer les IOC d'un texte ou rapport")
    p_ioc.add_argument("--file", help="Fichier texte à analyser (sinon stdin)")
    p_ioc.add_argument("--defang", action="store_true", help="Defanguer les IOC en sortie")
    p_ioc.set_defaults(func=cmd_ioc)

    p_logs = sub.add_parser("logs", help="Analyser un log SSH (brute force) ou Web (scan)")
    p_logs.add_argument("file", help="Chemin du fichier de log")
    p_logs.add_argument("--type", choices=["ssh", "web"], default="ssh")
    p_logs.add_argument("--threshold", type=int, default=5)
    p_logs.set_defaults(func=cmd_logs)

    p_pcap = sub.add_parser("pcap", help="Analyser un fichier .pcap (nécessite scapy)")
    p_pcap.add_argument("file", help="Chemin du fichier .pcap")
    p_pcap.set_defaults(func=cmd_pcap)

    p_email = sub.add_parser("email", help="Analyser un fichier .eml pour signes de phishing/BEC")
    p_email.add_argument("file", help="Chemin du fichier .eml")
    p_email.set_defaults(func=cmd_email)

    p_triage = sub.add_parser("triage", help="Triage statique d'un fichier suspect (hash, entropie, strings)")
    p_triage.add_argument("file", help="Chemin du fichier à analyser")
    p_triage.set_defaults(func=cmd_triage)

    p_recon = sub.add_parser("recon", help="Scan de découverte AUTORISÉ (nécessite fichier de scope)")
    p_recon.add_argument("target", help="Cible à scanner (doit être dans le fichier de scope)")
    p_recon.add_argument("--scope", required=True, help="Fichier listant les cibles autorisées")
    p_recon.add_argument("--operator", default="unknown", help="Ton nom/identifiant pour le log d'audit")
    p_recon.set_defaults(func=cmd_recon)

    p_dns = sub.add_parser("dns", help="Analyser un export de requêtes DNS (tunneling/exfiltration)")
    p_dns.add_argument("file", help="Fichier de log DNS (une requête par ligne)")
    p_dns.set_defaults(func=cmd_dns)

    p_web = sub.add_parser("web", help="Vérifier les en-têtes de sécurité HTTP d'une URL (passif)")
    p_web.add_argument("url", help="URL à vérifier, ex: https://example.com")
    p_web.set_defaults(func=cmd_web)

    p_jwt = sub.add_parser("jwt", help="Décoder (sans vérifier) un token JWT")
    p_jwt.add_argument("token", help="Le token JWT complet")
    p_jwt.set_defaults(func=cmd_jwt)

    p_osint = sub.add_parser("osint", help="OSINT passif : sous-domaines (crt.sh) ou typosquatting")
    p_osint.add_argument("domain", help="Domaine cible, ex: example.com")
    p_osint.add_argument("--typosquat", action="store_true", help="Générer des variantes typosquattées")
    p_osint.set_defaults(func=cmd_osint)

    p_secrets = sub.add_parser("secrets", help="Scanner un fichier/dossier à la recherche de secrets exposés")
    p_secrets.add_argument("path", help="Fichier ou dossier à scanner")
    p_secrets.set_defaults(func=cmd_secrets)

    p_decode = sub.add_parser("decode", help="Décoder automatiquement base64/hex/URL imbriqués")
    p_decode.add_argument("data", help="Chaîne à décoder")
    p_decode.set_defaults(func=cmd_decode)

    p_attack = sub.add_parser("attack", help="Mapper du texte/findings vers des techniques MITRE ATT&CK")
    p_attack.add_argument("--file", help="Fichier texte à analyser (sinon stdin)")
    p_attack.set_defaults(func=cmd_attack)

    p_ai = sub.add_parser("ai", help="Poser une question à l'assistant IA (API Claude)")
    p_ai.add_argument("--prompt", required=True, help="Question/contexte pour Claude")
    p_ai.set_defaults(func=cmd_ai)

    p_report = sub.add_parser("report", help="Générer un rapport Markdown consolidé multi-sources")
    p_report.add_argument("--ioc-file")
    p_report.add_argument("--ssh-log")
    p_report.add_argument("--web-log")
    p_report.add_argument("--pcap")
    p_report.add_argument("--eml")
    p_report.add_argument("--sample")
    p_report.add_argument("--dns-log")
    p_report.add_argument("--secrets-path")
    p_report.add_argument("--ai-summary", action="store_true", help="Ajouter un résumé généré par Claude")
    p_report.add_argument("--output", default="rapport_whitehat.md")
    p_report.set_defaults(func=cmd_full_report)

    return p


def main():
    parser = build_parser()
    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
