"""
Module Encodage/Décodage — utilitaire transverse fréquemment requis en analyse de
malware/payloads obfusqués (base64, hex, URL-encoding empilés).
"""
import base64
import binascii
import urllib.parse


def auto_decode(data: str, max_layers: int = 5) -> dict:
    """Tente de décoder automatiquement les couches d'encodage successives (base64/hex/URL)."""
    layers = []
    current = data
    for _ in range(max_layers):
        decoded, method = _try_decode_one_layer(current)
        if decoded is None or decoded == current:
            break
        layers.append({"method": method, "result": decoded})
        current = decoded
    return {"original": data, "layers_decoded": len(layers), "steps": layers, "final_result": current}


def _try_decode_one_layer(s: str):
    s_stripped = s.strip()
    # URL-encoding
    if "%" in s_stripped:
        try:
            decoded = urllib.parse.unquote(s_stripped)
            if decoded != s_stripped:
                return decoded, "url-decode"
        except Exception:
            pass
    # Hex
    hex_candidate = s_stripped.replace(" ", "").replace("0x", "")
    if re_is_hex(hex_candidate) and len(hex_candidate) % 2 == 0 and len(hex_candidate) >= 4:
        try:
            decoded = bytes.fromhex(hex_candidate).decode("utf-8", errors="strict")
            return decoded, "hex-decode"
        except Exception:
            pass
    # Base64
    try:
        padded = s_stripped + "=" * (-len(s_stripped) % 4)
        decoded_bytes = base64.b64decode(padded, validate=True)
        decoded = decoded_bytes.decode("utf-8", errors="strict")
        if decoded.isprintable():
            return decoded, "base64-decode"
    except (binascii.Error, ValueError, UnicodeDecodeError):
        pass
    return None, None


def re_is_hex(s: str) -> bool:
    try:
        int(s, 16)
        return True
    except ValueError:
        return False


def encode_base64(data: str) -> str:
    return base64.b64encode(data.encode()).decode()


def encode_hex(data: str) -> str:
    return data.encode().hex()


def encode_url(data: str) -> str:
    return urllib.parse.quote(data)
