"""
Module Phishing — Skills sources: analyzing-email-headers-for-phishing-investigation,
detecting-business-email-compromise, detecting-qr-code-phishing-with-email-security,
detecting-email-forwarding-rules-attack
Utilise uniquement la stdlib (module email) — aucune dépendance externe requise.
"""
from email import policy
from email.parser import BytesParser
from whitehat_toolkit import utils

URGENCY_KEYWORDS = (
    "urgent", "immediately", "immédiatement", "verify your account", "vérifiez votre compte",
    "suspended", "suspendu", "action required", "action requise", "wire transfer",
    "virement", "gift card", "carte cadeau", "click here", "cliquez ici", "password expires",
)


def analyze_eml(path: str) -> dict:
    """Analyse un fichier .eml : en-têtes d'authentification, mismatch From/Reply-To, mots-clés d'urgence, IOC."""
    with open(path, "rb") as f:
        msg = BytesParser(policy=policy.default).parse(f)

    from_addr = msg.get("From", "")
    reply_to = msg.get("Reply-To", "")
    return_path = msg.get("Return-Path", "")
    auth_results = msg.get("Authentication-Results", "")

    findings = []

    if reply_to and reply_to != from_addr and _extract_domain(reply_to) != _extract_domain(from_addr):
        findings.append(f"Reply-To ({reply_to}) diffère du domaine de From ({from_addr}) — signe classique de phishing/BEC")

    if return_path and _extract_domain(return_path) != _extract_domain(from_addr):
        findings.append(f"Return-Path ({return_path}) diffère du domaine de From — possible usurpation")

    auth_lower = auth_results.lower()
    for mech in ("spf", "dkim", "dmarc"):
        if mech in auth_lower and f"{mech}=fail" in auth_lower.replace(" ", ""):
            findings.append(f"Échec d'authentification {mech.upper()} détecté dans Authentication-Results")
    if not auth_results:
        findings.append("Aucun en-tête Authentication-Results trouvé (impossible de vérifier SPF/DKIM/DMARC)")

    body = _get_body_text(msg)
    hits = [kw for kw in URGENCY_KEYWORDS if kw.lower() in body.lower()]
    if hits:
        findings.append(f"Mots-clés d'urgence/ingénierie sociale détectés: {', '.join(hits)}")

    iocs = utils.extract_iocs(body)

    return {
        "from": from_addr,
        "reply_to": reply_to,
        "return_path": return_path,
        "subject": msg.get("Subject", ""),
        "authentication_results_raw": auth_results,
        "findings": findings,
        "risk_level": _risk_level(findings),
        "iocs_in_body": iocs,
    }


def _extract_domain(addr: str) -> str:
    if "@" in addr:
        return addr.split("@")[-1].strip(" >").lower()
    return addr.lower()


def _get_body_text(msg) -> str:
    if msg.is_multipart():
        parts = []
        for part in msg.walk():
            if part.get_content_type() == "text/plain":
                try:
                    parts.append(part.get_content())
                except Exception:
                    pass
        return "\n".join(parts)
    try:
        return msg.get_content()
    except Exception:
        return ""


def _risk_level(findings: list) -> str:
    if len(findings) >= 3:
        return "ÉLEVÉ"
    if len(findings) >= 1:
        return "MOYEN"
    return "FAIBLE"
