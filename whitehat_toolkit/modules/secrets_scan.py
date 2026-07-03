"""
Module Scan de secrets — Skills sources: detecting-aws-credential-exposure-with-trufflehog,
building-devsecops-pipeline-with-gitlab-ci, analyzing-sbom-for-supply-chain-vulnerabilities
Scanne du code source / fichiers texte à la recherche de secrets codés en dur
(clés API, clés privées, credentials). Utile avant un commit ou un audit de code.
"""
import os
import re

SECRET_PATTERNS = [
    ("AWS Access Key ID", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("AWS Secret Access Key (probable)", re.compile(r"(?i)aws_secret_access_key\s*=\s*[\"']?[A-Za-z0-9/+=]{40}")),
    ("Clé privée RSA/EC/OpenSSH", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("Token GitHub", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,255}\b")),
    ("Clé API Slack", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b")),
    ("Clé API générique", re.compile(r"(?i)(api[_-]?key|secret|token)\s*[:=]\s*[\"'][A-Za-z0-9_\-]{16,}[\"']")),
    ("Clé API Anthropic", re.compile(r"\bsk-ant-[A-Za-z0-9_\-]{20,}\b")),
    ("Clé API OpenAI", re.compile(r"\bsk-[A-Za-z0-9]{20,}\b")),
    ("Chaîne de connexion DB avec mot de passe", re.compile(r"(?i)(postgres|mysql|mongodb)://[^:\s]+:[^@\s]+@")),
    ("JWT", re.compile(r"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b")),
]

SKIP_DIRS = {".git", "node_modules", "venv", "__pycache__", ".venv", "dist", "build"}
SKIP_EXT = {".png", ".jpg", ".jpeg", ".gif", ".pdf", ".zip", ".exe", ".dll", ".so", ".pyc"}


def scan_path(target: str, max_file_size_mb: float = 5.0) -> dict:
    """Scanne un fichier ou un dossier (récursivement) à la recherche de secrets exposés."""
    findings = []
    files_scanned = 0

    paths = [target] if os.path.isfile(target) else _walk(target)
    for filepath in paths:
        if os.path.splitext(filepath)[1].lower() in SKIP_EXT:
            continue
        try:
            if os.path.getsize(filepath) > max_file_size_mb * 1024 * 1024:
                continue
            with open(filepath, "r", errors="ignore") as f:
                content = f.read()
        except (OSError, UnicodeDecodeError):
            continue

        files_scanned += 1
        for label, pattern in SECRET_PATTERNS:
            for m in pattern.finditer(content):
                line_no = content[:m.start()].count("\n") + 1
                snippet = m.group(0)
                masked = snippet[:6] + "*" * max(0, len(snippet) - 10) + snippet[-4:] if len(snippet) > 12 else "***"
                findings.append({
                    "file": filepath, "line": line_no, "type": label, "masked_match": masked,
                })

    return {"files_scanned": files_scanned, "secrets_found": len(findings), "findings": findings}


def _walk(root: str):
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for fn in filenames:
            yield os.path.join(dirpath, fn)
