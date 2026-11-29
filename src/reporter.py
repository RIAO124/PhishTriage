from datetime import datetime, timezone
import json
from typing import Any, Dict, List
from src.eml_parser import defang_ioc


SUSPICIOUS_EXTENSIONS = (".exe", ".scr", ".js", ".vbs", ".ps1", ".bat", ".cmd", ".iso", ".img", ".lnk", ".hta")


def evaluate_risk(parsed_data: Dict[str, Any], intel_results: Dict[str, Any]) -> Dict[str, Any]:
    score = 0
    findings: List[str] = []
    mitre_techniques: List[str] = []

    headers = parsed_data["headers"]
    auth = headers["authentication"]

    if headers["reply_to_mismatch"]:
        score += 25
        findings.append(f"Reply-To domain mismatch ({headers['from_address']} vs {headers['reply_to_address']})")
        mitre_techniques.append("T1566.002 - Phishing: Spearphishing Link / Spoofed Sender")

    for proto in ("spf", "dkim", "dmarc"):
        if auth.get(proto) in ("fail", "softfail"):
            score += 15
            findings.append(f"Email authentication failed: {proto.upper()}={auth[proto]}")

    for att in parsed_data["attachments"]:
        fname = att["filename"].lower()
        if fname.endswith(SUSPICIOUS_EXTENSIONS):
            score += 35
            findings.append(f"High-risk attachment extension detected: {att['filename']}")
            mitre_techniques.append("T1566.001 - Phishing: Spearphishing Attachment")

    for hash_res in intel_results.get("hashes", []):
        vt = hash_res.get("intel", {})
        if vt.get("malicious", 0) > 0:
            score += 50
            findings.append(f"Malicious attachment hash on VirusTotal ({vt['malicious']} detections): {hash_res['sha256']}")
            mitre_techniques.append("T1204.002 - User Execution: Malicious File")

    for url_res in intel_results.get("urls", []):
        vt = url_res.get("intel", {})
        if vt.get("malicious", 0) > 0:
            score += 40
            findings.append(f"Malicious URL flagged on VirusTotal ({vt['malicious']} detections): {defang_ioc(url_res['url'])}")
            mitre_techniques.append("T1204.001 - User Execution: Malicious Link")

    for ip_res in intel_results.get("ips", []):
        vt = ip_res.get("intel", {})
        if vt.get("malicious", 0) > 0:
            score += 30
            findings.append(f"Malicious sender IP on VirusTotal ({vt['malicious']} detections): {defang_ioc(ip_res['ip'])}")

    score = min(score, 100)
    if score >= 60:
        verdict = "HIGH / MALICIOUS"
    elif score >= 25:
        verdict = "MEDIUM / SUSPICIOUS"
    else:
        verdict = "LOW / BENIGN"

    return {
        "risk_score": score,
        "verdict": verdict,
        "findings": findings,
        "mitre_attack": sorted(set(mitre_techniques)),
    }


def render_markdown_report(source_file: str, parsed_data: Dict[str, Any], intel_results: Dict[str, Any], assessment: Dict[str, Any]) -> str:
    now_utc = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    h = parsed_data["headers"]
    auth = h["authentication"]

    lines = [
        "# SOC Phishing Triage Report",
        "",
        f"- **Generated:** {now_utc}",
        f"- **Source Artifact:** `{source_file}`",
        f"- **Verdict:** **{assessment['verdict']}** (Risk Score: `{assessment['risk_score']}/100`)",
        "",
        "## 1. Email Header & Authentication Summary",
        "| Field | Value |",
        "|---|---|",
        f"| **Subject** | {h['subject']} |",
        f"| **Date** | {h['date']} |",
        f"| **From** | `{h['from_address']}` |",
        f"| **Reply-To** | `{h['reply_to_address'] or 'N/A'}` |",
        f"| **Return-Path** | `{h['return_path'] or 'N/A'}` |",
        f"| **Auth Checks** | SPF: `{auth['spf']}` / DKIM: `{auth['dkim']}` / DMARC: `{auth['dmarc']}` |",
        "",
        "## 2. Key Detection Findings",
    ]

    if assessment["findings"]:
        for item in assessment["findings"]:
            lines.append(f"- {item}")
    else:
        lines.append("- No high-risk anomalies detected by static heuristics or VirusTotal.")

    lines.extend(["", "## 3. MITRE ATT&CK Mapping"])
    if assessment["mitre_attack"]:
        for tech in assessment["mitre_attack"]:
            lines.append(f"- `{tech}`")
    else:
        lines.append("- None mapped")

    lines.extend(["", "## 4. Extracted & Defanged IOCs (VirusTotal)"])
    lines.append("### Originating Public IPs")
    if intel_results["ips"]:
        for entry in intel_results["ips"]:
            lines.append(f"- `{defang_ioc(entry['ip'])}` -> `{json.dumps(entry['intel'])}`")
    else:
        lines.append("- None extracted")

    lines.append("\n### URLs")
    if intel_results["urls"]:
        for entry in intel_results["urls"]:
            lines.append(f"- `{defang_ioc(entry['url'])}` -> `{json.dumps(entry['intel'])}`")
    else:
        lines.append("- None extracted")

    lines.append("\n### Attachments (SHA-256)")
    if intel_results["hashes"]:
        for entry in intel_results["hashes"]:
            lines.append(f"- **{entry['filename']}** (`{entry['sha256']}`) -> `{json.dumps(entry['intel'])}`")
    else:
        lines.append("- None attached")

    return "\n".join(lines) + "\n"
