import json
import os
from typing import Any, Dict
from google import genai
from google.genai import types


SYSTEM_PROMPT = """
You are a Senior Tier-2 SOC Analyst. Analyse the provided raw SIEM/endpoint alert,
extracted IOCs (including any decoded PowerShell commands), and threat intelligence enrichment data.

Return ONLY valid JSON with this exact schema:
{
  "verdict": "True Positive | False Positive | Suspicious - Needs Investigation",
  "severity": "Critical | High | Medium | Low",
  "confidence": "High | Medium | Low",
  "executive_summary": "2-3 crisp sentences explaining what happened and why it matters.",
  "mitre_attack": [
    {
      "tactic": "e.g., Execution",
      "technique_id": "e.g., T1059.001",
      "technique_name": "e.g., PowerShell"
    }
  ],
  "key_findings": ["Bullet 1", "Bullet 2", "Bullet 3"],
  "containment_steps": ["Immediate action 1", "Action 2", "Action 3"],
  "investigation_queries": ["Suggested SIEM/KQL/Splunk pivot query 1", "Query 2"]
}

Rules:
- Be factual and concise.
- Never invent IOCs, hostnames, or detections that are not in the input.
- If threat intel lookups were skipped or returned not_found, note that transparently.
"""


def run_ai_triage(alert_data: dict, iocs: dict, enrichment: dict) -> Dict[str, Any]:
    api_key = os.getenv("GEMINI_API_KEY", "").strip()
    if not api_key or api_key == "your_gemini_api_key_here":
        raise ValueError("GEMINI_API_KEY is missing in your .env file.")

    model_name = os.getenv("GEMINI_MODEL", "gemini-3.8-flash").strip() or "gemini-3.8-flash"
    client = genai.Client(api_key=api_key)

    payload = {
        "raw_alert": alert_data,
        "extracted_iocs": iocs,
        "threat_intel_enrichment": enrichment,
    }

    response = client.models.generate_content(
        model=model_name,
        contents=json.dumps(payload, indent=2),
        config=types.GenerateContentConfig(
            system_instruction=SYSTEM_PROMPT,
            response_mime_type="application/json",
        ),
    )

    return json.loads(response.text)
