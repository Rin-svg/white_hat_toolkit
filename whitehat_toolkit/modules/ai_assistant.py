"""
Module Assistant IA (API Claude/Anthropic) — vient en appui des autres modules pour :
résumer un rapport en langage clair, suggérer des prochaines étapes d'investigation,
expliquer un IOC ou une technique, et prioriser des findings.

Nécessite la variable d'environnement ANTHROPIC_API_KEY et le paquet `anthropic`
(pip install anthropic). Aucune clé n'est jamais codée en dur.
"""
import json
from whitehat_toolkit import config

try:
    import anthropic
    ANTHROPIC_AVAILABLE = True
except ImportError:
    ANTHROPIC_AVAILABLE = False

DEFAULT_MODEL = config.CLAUDE_MODEL

SYSTEM_PROMPT = (
    "Tu es un assistant SOC/blue-team senior qui aide un analyste junior (étudiant en "
    "cybersécurité) à interpréter des résultats d'outils défensifs (IOC, logs, pcap, "
    "phishing, triage de fichiers). Tu restes strictement défensif/pédagogique : tu "
    "n'aides jamais à construire une attaque, un exploit ou du code malveillant. "
    "Réponds en français, de façon claire, structurée et actionnable."
)


def _get_client():
    if not ANTHROPIC_AVAILABLE:
        return None, {"error": "le paquet 'anthropic' n'est pas installé (pip install anthropic)"}
    if not config.ANTHROPIC_API_KEY:
        return None, {"error": "ANTHROPIC_API_KEY non défini dans l'environnement"}
    return anthropic.Anthropic(api_key=config.ANTHROPIC_API_KEY), None


def ask(prompt: str, model: str = None, max_tokens: int = 1500) -> dict:
    """Pose une question libre à Claude avec le contexte SOC/blue-team."""
    client, err = _get_client()
    if err:
        return err
    try:
        resp = client.messages.create(
            model=model or DEFAULT_MODEL,
            max_tokens=max_tokens,
            system=SYSTEM_PROMPT,
            messages=[{"role": "user", "content": prompt}],
        )
        text = "".join(block.text for block in resp.content if block.type == "text")
        return {"response": text, "model": model or DEFAULT_MODEL}
    except Exception as e:
        return {"error": str(e)}


def summarize_findings(sections: dict, model: str = None) -> dict:
    """Résume un dict de résultats (sorti des autres modules) en langage clair, en français."""
    payload = json.dumps(sections, ensure_ascii=False, default=str, indent=2)
    prompt = (
        "Voici les résultats bruts (JSON) d'une analyse défensive multi-sources "
        "(IOC, logs, pcap, email, triage de fichier...). Résume en français pour un "
        "rapport d'incident : 1) ce qui s'est passé en 3-4 phrases, 2) le niveau de "
        "gravité estimé (faible/moyen/élevé/critique) avec justification, 3) les indicateurs "
        "clés à retenir, 4) les zones d'incertitude qui méritent une vérification manuelle.\n\n"
        f"```json\n{payload}\n```"
    )
    return ask(prompt, model=model, max_tokens=1200)


def suggest_next_steps(sections: dict, model: str = None) -> dict:
    """Suggère les prochaines étapes d'investigation/réponse à incident, sous forme de checklist."""
    payload = json.dumps(sections, ensure_ascii=False, default=str, indent=2)
    prompt = (
        "À partir de ces résultats d'analyse défensive (JSON ci-dessous), propose une "
        "checklist priorisée des prochaines étapes d'investigation et de réponse à incident "
        "(confinement, éradication, remédiation). Sois concret et actionnable, format liste à puces.\n\n"
        f"```json\n{payload}\n```"
    )
    return ask(prompt, model=model, max_tokens=1000)


def explain_ioc(ioc: str, model: str = None) -> dict:
    """Donne un contexte pédagogique sur un IOC donné (IP, domaine, hash...) pour un étudiant."""
    prompt = (
        f"Explique en français, pour un étudiant en cybersécurité, ce qu'est l'indicateur "
        f"de compromission suivant et comment un analyste SOC devrait l'investiguer de façon "
        f"méthodique (sans supposer de résultat) : {ioc}"
    )
    return ask(prompt, model=model, max_tokens=600)
