"""Configuration et clés API (lues depuis l'environnement, jamais en dur)."""
import os

ABUSEIPDB_API_KEY = os.environ.get("ABUSEIPDB_API_KEY", "")
VT_API_KEY = os.environ.get("VT_API_KEY", "")
OTX_API_KEY = os.environ.get("OTX_API_KEY", "")

ANTHROPIC_API_KEY = os.environ.get("ANTHROPIC_API_KEY", "")
CLAUDE_MODEL = os.environ.get("CLAUDE_MODEL", "claude-sonnet-5")

AUDIT_LOG_PATH = os.environ.get("WHITEHAT_AUDIT_LOG", "whitehat_audit.log")
