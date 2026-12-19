import json
from pathlib import Path
import streamlit as st
from dotenv import load_dotenv

from src.ioc_extractor import extract_iocs
from src.enrichment import enrich_iocs
from src.ai_triage import run_ai_triage

load_dotenv()

st.set_page_config(page_title="AI SOC Alert Triage Assistant", layout="wide")
st.title("AI SOC Alert Triage & Enrichment Assistant")
st.caption(
    "Automated IOC extraction, PowerShell Base64 decoding, AbuseIPDB/VirusTotal enrichment, and MITRE ATT&CK triage"
)

sample_dir = Path("sample_alerts")
sample_files = sorted(sample_dir.glob("*.json")) if sample_dir.exists() else []

with st.sidebar:
    st.header("Alert Input")
    input_mode = st.radio("Choose input source:", ["Sample Alert", "Upload JSON", "Paste Raw JSON"])

    alert_text = "{}"
    if input_mode == "Sample Alert" and sample_files:
        selected_sample = st.selectbox(
            "Select a sample SIEM alert:",
            sample_files,
            format_func=lambda p: p.name,
        )
        alert_text = selected_sample.read_text(encoding="utf-8")
        with st.expander("Preview selected JSON"):
            st.code(alert_text, language="json")
    elif input_mode == "Upload JSON":
        uploaded_file = st.file_uploader("Upload SIEM JSON Alert", type=["json"])
        if uploaded_file:
            alert_text = uploaded_file.read().decode("utf-8")
    else:
        default_text = sample_files[0].read_text(encoding="utf-8") if sample_files else "{}"
        alert_text = st.text_area("Paste raw JSON alert:", value=default_text, height=340)

    run_btn = st.button("Run SOC Triage", type="primary", use_container_width=True)


def build_markdown_report(alert_data: dict, iocs: dict, enrichment: dict, triage: dict) -> str:
    mitre_lines = "\n".join(
        f"- **{m.get('technique_id', 'N/A')}** ({m.get('tactic', 'N/A')}): {m.get('technique_name', 'N/A')}"
        for m in triage.get("mitre_attack", [])
    )
    findings = "\n".join(f"- {f}" for f in triage.get("key_findings", []))
    containment = "\n".join(f"- [ ] {step}" for step in triage.get("containment_steps", []))
    queries = "\n".join(f"- `{q}`" for q in triage.get("investigation_queries", []))

    return f"""# SOC Incident Triage Report
- **Alert ID:** {alert_data.get('alert_id', 'N/A')}
- **Rule Name:** {alert_data.get('rule_name', 'N/A')}
- **Verdict:** {triage.get('verdict', 'Unknown')}
- **Severity:** {triage.get('severity', 'Unknown')} (Confidence: {triage.get('confidence', 'Unknown')})

## Executive Summary
{triage.get('executive_summary', '')}

## Key Findings
{findings or '- None recorded'}

## MITRE ATT&CK Mapping
{mitre_lines or '- None mapped'}

## Extracted Public IOCs
- **Public IPs:** {', '.join(iocs.get('public_ips', [])) or 'None'}
- **SHA-256 Hashes:** {', '.join(iocs.get('sha256', [])) or 'None'}
- **URLs:** {', '.join(iocs.get('urls', [])) or 'None'}

## Recommended Containment Steps
{containment or '- None specified'}

## Suggested Follow-up SIEM Queries
{queries or '- None specified'}
"""


if run_btn:
    try:
        alert_data = json.loads(alert_text)
    except json.JSONDecodeError as exc:
        st.error(f"Invalid JSON input: {exc}")
        st.stop()

    with st.spinner("Extracting IOCs and enriching via Threat Intel APIs..."):
        iocs = extract_iocs(alert_data)
        enrichment = enrich_iocs(iocs)

    with st.spinner("Running Tier-2 AI SOC Analysis..."):
        try:
            triage = run_ai_triage(alert_data, iocs, enrichment)
        except Exception as exc:
            st.error(f"AI Triage failed: {exc}")
            st.stop()

    col1, col2, col3 = st.columns(3)
    col1.metric("Verdict", triage.get("verdict", "Unknown"))
    col2.metric("Severity", triage.get("severity", "Unknown"))
    col3.metric("Confidence", triage.get("confidence", "Unknown"))

    st.subheader("Executive Summary")
    st.info(triage.get("executive_summary", ""))

    if iocs.get("decoded_powershell"):
        st.subheader("Decoded Base64 PowerShell Payload")
        for cmd in iocs["decoded_powershell"]:
            st.code(cmd, language="powershell")

    left, right = st.columns(2)
    with left:
        st.subheader("MITRE ATT&CK Mapping")
        for item in triage.get("mitre_attack", []):
            st.markdown(
                f"- **`{item.get('technique_id', 'N/A')}`** — {item.get('technique_name', 'N/A')} *({item.get('tactic', 'N/A')})*"
            )

        st.subheader("Key Findings")
        for finding in triage.get("key_findings", []):
            st.markdown(f"- {finding}")

    with right:
        st.subheader("Containment Checklist")
        for idx, step in enumerate(triage.get("containment_steps", [])):
            st.checkbox(step, value=False, key=f"contain_{idx}")

        st.subheader("Follow-up SIEM Hunt Queries")
        for query in triage.get("investigation_queries", []):
            st.code(query, language="text")

    with st.expander("View Extracted IOCs & Threat Intel Enrichment JSON"):
        st.json({"iocs": iocs, "enrichment": enrichment})

    report_md = build_markdown_report(alert_data, iocs, enrichment, triage)
    st.download_button(
        label="Download Incident Report (.md)",
        data=report_md,
        file_name=f"incident_report_{alert_data.get('alert_id', 'alert')}.md",
        mime="text/markdown",
    )
