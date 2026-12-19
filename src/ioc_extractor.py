import base64
import ipaddress
import json
import re
from typing import Dict, List


IPV4_REGEX = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
SHA256_REGEX = re.compile(r"\b[a-fA-F0-9]{64}\b")
MD5_REGEX = re.compile(r"\b[a-fA-F0-9]{32}\b")
URL_REGEX = re.compile(r"https?://[^\s\"'<>]+")
PS_ENC_REGEX = re.compile(r"(?i)(?:-enc|-encodedcommand)\s+([A-Za-z0-9+/=]{16,})")


def is_public_ip(ip_str: str) -> bool:
    try:
        ip_obj = ipaddress.ip_address(ip_str)
        return ip_obj.is_global
    except ValueError:
        return False


def decode_encoded_powershell(raw_text: str) -> List[str]:
    """Detects and decodes UTF-16LE Base64 PowerShell commands commonly used in attacks."""
    decoded_commands = []
    for match in PS_ENC_REGEX.findall(raw_text):
        try:
            padded = match + "=" * (-len(match) % 4)
            decoded = base64.b64decode(padded).decode("utf-16le", errors="ignore").strip()
            if decoded:
                decoded_commands.append(decoded)
        except Exception:
            continue
    return decoded_commands


def extract_iocs(alert_data: dict) -> Dict[str, List[str]]:
    raw_text = json.dumps(alert_data)
    decoded_ps = decode_encoded_powershell(raw_text)
    combined_text = raw_text + " " + " ".join(decoded_ps)

    raw_ips = set(IPV4_REGEX.findall(combined_text))
    public_ips = sorted([ip for ip in raw_ips if is_public_ip(ip)])
    private_ips = sorted([ip for ip in raw_ips if not is_public_ip(ip)])

    sha256_hashes = sorted(set(SHA256_REGEX.findall(combined_text)))
    raw_md5s = set(MD5_REGEX.findall(combined_text))
    md5_hashes = sorted(
        [h for h in raw_md5s if not any(h in s for s in sha256_hashes)]
    )
    urls = sorted(set(URL_REGEX.findall(combined_text)))

    return {
        "public_ips": public_ips,
        "private_ips": private_ips,
        "sha256": sha256_hashes,
        "md5": md5_hashes,
        "urls": urls,
        "decoded_powershell": decoded_ps,
    }
