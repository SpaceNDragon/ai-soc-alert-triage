# AI SOC Alert Triage & Enrichment Assistant

An automated Tier-1/Tier-2 SOC workflow tool that ingests raw SIEM/Sysmon JSON alerts, extracts Indicators of Compromise (IOCs), decodes obfuscated Base64 PowerShell commands, enriches public IOCs against live Threat Intelligence APIs, and produces structured incident triage reports mapped to the **MITRE ATT&CK** framework.

## Why I Built This
SOC analysts face heavy alert fatigue from manually copying IPs and hashes into VirusTotal and AbuseIPDB, decoding Base64 PowerShell strings, and drafting repetitive escalation notes. This tool automates first-pass enrichment and standardises analyst handoff reports in seconds.

## Architecture
`Raw SIEM JSON` → `IOC Extractor & Base64 PowerShell Decoder (filters RFC1918 private IPs)` → `AbuseIPDB + VirusTotal v3 Enrichment` → `Gemini AI Triage (Structured JSON)` → `Streamlit Dashboard + Exportable Markdown Incident Report`

## Key Features
- **Smart IOC Extraction:** Parses IPv4 addresses, SHA-256/MD5 hashes, and URLs while skipping internal private IPs (`10.0.0.0/8`, `192.168.0.0/16`) so external API quotas are never wasted.
- **Automatic PowerShell Base64 Decoding:** Detects `-Enc` / `-EncodedCommand` arguments, decodes UTF-16LE payloads, and extracts hidden URLs/IPs embedded inside them.
- **Live Threat Intelligence:** Automated reputation checks via AbuseIPDB and VirusTotal v3 with graceful fallback when optional keys are omitted.
- **MITRE ATT&CK Mapping & Playbooks:** Outputs structured verdict, severity, ATT&CK tactics/technique IDs, containment checklists, follow-up SIEM hunt queries, and a downloadable `.md` incident report.

## Demo Screenshots

### 1. AI Triage Verdict, Executive Summary & Decoded PowerShell
![AI Triage Verdict and Decoded PowerShell](screenshots/dashboard6.png)

### 2. MITRE ATT&CK Mapping, Containment Playbook & SIEM Hunt Queries
![MITRE ATT&CK Mapping and SIEM Hunt Queries](screenshots/dashboard7.png)

### 3. Multi-Source Alert Input (Sample, Upload, or Raw JSON)
![Raw JSON Alert Input](screenshots/dashboard3.png)


## Quick Start

```bash
git clone [https://github.com/SpaceNDragon/ai-soc-alert-triage.git](https://github.com/SpaceNDragon/ai-soc-alert-triage.git)
cd ai-soc-alert-triage
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
# Add GEMINI_API_KEY (and optional ABUSEIPDB_API_KEY, VIRUSTOTAL_API_KEY) to .env
streamlit run app.py
