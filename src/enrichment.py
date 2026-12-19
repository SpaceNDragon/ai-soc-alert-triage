import os
from typing import Any, Dict
import requests


def check_abuseipdb(ip: str) -> Dict[str, Any]:
    api_key = os.getenv("ABUSEIPDB_API_KEY", "").strip()
    if not api_key or api_key == "your_abuseipdb_api_key_here":
        return {"status": "skipped", "reason": "ABUSEIPDB_API_KEY not set"}

    url = "https://api.abuseipdb.com/api/v2/check"
    headers = {"Accept": "application/json", "Key": api_key}
    params = {"ipAddress": ip, "maxAgeInDays": 90}

    try:
        resp = requests.get(url, headers=headers, params=params, timeout=10)
        if resp.status_code == 200:
            data = resp.json().get("data", {})
            return {
                "status": "ok",
                "abuse_confidence_score": data.get("abuseConfidenceScore"),
                "country_code": data.get("countryCode"),
                "isp": data.get("isp"),
                "usage_type": data.get("usageType"),
                "total_reports": data.get("totalReports"),
                "is_tor": data.get("isTor"),
            }
        return {"status": "error", "http_code": resp.status_code}
    except requests.RequestException as exc:
        return {"status": "error", "reason": str(exc)}


def check_virustotal_hash(file_hash: str) -> Dict[str, Any]:
    api_key = os.getenv("VIRUSTOTAL_API_KEY", "").strip()
    if not api_key or api_key == "your_virustotal_api_key_here":
        return {"status": "skipped", "reason": "VIRUSTOTAL_API_KEY not set"}

    url = f"https://www.virustotal.com/api/v3/files/{file_hash}"
    headers = {"x-apikey": api_key}

    try:
        resp = requests.get(url, headers=headers, timeout=10)
        if resp.status_code == 200:
            attrs = resp.json().get("data", {}).get("attributes", {})
            stats = attrs.get("last_analysis_stats", {})
            return {
                "status": "ok",
                "malicious": stats.get("malicious", 0),
                "suspicious": stats.get("suspicious", 0),
                "harmless": stats.get("harmless", 0),
                "undetected": stats.get("undetected", 0),
                "meaningful_name": attrs.get("meaningful_name", "Unknown"),
            }
        if resp.status_code == 404:
            return {"status": "not_found", "message": "Hash not seen on VirusTotal"}
        return {"status": "error", "http_code": resp.status_code}
    except requests.RequestException as exc:
        return {"status": "error", "reason": str(exc)}


def enrich_iocs(iocs: Dict[str, list]) -> Dict[str, Any]:
    results = {"ip_reputation": {}, "hash_reputation": {}}

    for ip in iocs.get("public_ips", [])[:5]:
        results["ip_reputation"][ip] = check_abuseipdb(ip)

    all_hashes = iocs.get("sha256", []) + iocs.get("md5", [])
    for file_hash in all_hashes[:5]:
        results["hash_reputation"][file_hash] = check_virustotal_hash(file_hash)

    return results
