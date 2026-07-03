"""
Module Sécurité Web — Skills sources: conducting-api-security-testing (volet passif),
detecting-api-enumeration-attacks, detecting-broken-object-property-level-authorization
Analyse PASSIVE uniquement (lecture d'en-têtes HTTP, décodage JWT sans bypass de signature).
"""
import base64
import json

try:
    import requests
except ImportError:
    requests = None

RECOMMENDED_HEADERS = {
    "Strict-Transport-Security": "Protège contre le downgrade HTTP",
    "Content-Security-Policy": "Limite XSS et injection de contenu",
    "X-Content-Type-Options": "Empêche le MIME-sniffing",
    "X-Frame-Options": "Protège contre le clickjacking",
    "Referrer-Policy": "Limite la fuite d'informations via le referrer",
    "Permissions-Policy": "Restreint les APIs navigateur sensibles",
}


def check_security_headers(url: str, timeout: float = 10.0) -> dict:
    """Vérifie la présence des en-têtes de sécurité HTTP recommandés (lecture seule, sans intrusion)."""
    if not requests:
        return {"error": "le paquet 'requests' n'est pas installé (pip install requests)"}
    try:
        resp = requests.get(url, timeout=timeout, allow_redirects=True)
    except Exception as e:
        return {"error": str(e)}

    present = {h: resp.headers.get(h) for h in RECOMMENDED_HEADERS if h in resp.headers}
    missing = {h: why for h, why in RECOMMENDED_HEADERS.items() if h not in resp.headers}
    server_banner = resp.headers.get("Server", "")
    powered_by = resp.headers.get("X-Powered-By", "")

    return {
        "url": url,
        "status_code": resp.status_code,
        "headers_present": present,
        "headers_missing": missing,
        "info_disclosure": {
            "server_banner": server_banner,
            "x_powered_by": powered_by,
        },
        "score": f"{len(present)}/{len(RECOMMENDED_HEADERS)}",
    }


def decode_jwt(token: str) -> dict:
    """Décode (sans vérifier) un JWT pour inspection. N'EST PAS une validation de signature."""
    try:
        parts = token.split(".")
        if len(parts) != 3:
            return {"error": "Format JWT invalide (3 parties attendues: header.payload.signature)"}

        def _b64decode(segment: str) -> dict:
            padded = segment + "=" * (-len(segment) % 4)
            return json.loads(base64.urlsafe_b64decode(padded))

        header = _b64decode(parts[0])
        payload = _b64decode(parts[1])
        warnings = []
        if header.get("alg", "").lower() == "none":
            warnings.append("alg=none détecté : vulnérabilité critique si le serveur l'accepte")
        if "exp" not in payload:
            warnings.append("Pas de claim 'exp' (expiration) : le token pourrait être valide indéfiniment")
        return {"header": header, "payload": payload, "signature_present": bool(parts[2]),
                "warnings": warnings, "note": "Signature NON vérifiée — inspection uniquement"}
    except Exception as e:
        return {"error": f"Échec du décodage: {e}"}
