import argparse
import json
from pathlib import Path
import sys

# Permite rularea directa cu python src/main.py sau butonul Run din PyCharm
ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from dotenv import load_dotenv
from src.eml_parser import parse_eml_file
from src.intel_client import VirusTotalClient
from src.reporter import evaluate_risk, render_markdown_report


def main() -> None:
    load_dotenv()

    parser = argparse.ArgumentParser(
        description="PhishTriage CLI - Automated SOC Phishing & VirusTotal IOC Triage Tool"
    )
    parser.add_argument("-f", "--file", required=True, help="Path to target .eml file")
    parser.add_argument("-o", "--output", default="reports/triage_report.md", help="Output Markdown report path")
    parser.add_argument("--json", action="store_true", help="Also export structured JSON output")
    parser.add_argument("--offline", action="store_true", help="Run static header/IOC extraction without VirusTotal API calls")
    parser.add_argument("--free-tier", action="store_true", help="Add 15s delay between VirusTotal requests (4 req/min limit)")
    args = parser.parse_args()

    eml_path = Path(args.file)
    if not eml_path.is_file():
        raise FileNotFoundError(f"EML file not found: {eml_path}")

    parsed = parse_eml_file(str(eml_path))
    delay = 15.0 if args.free_tier else 0.0
    vt_client = VirusTotalClient(rate_limit_delay=delay)

    intel_results = {"ips": [], "urls": [], "hashes": []}

    for ip in parsed["network_iocs"]["originating_ips"]:
        intel = {"status": "offline"} if args.offline else vt_client.check_ip(ip)
        intel_results["ips"].append({"ip": ip, "intel": intel})

    for url in parsed["network_iocs"]["urls"]:
        intel = {"status": "offline"} if args.offline else vt_client.check_url(url)
        intel_results["urls"].append({"url": url, "intel": intel})

    for att in parsed["attachments"]:
        intel = {"status": "offline"} if args.offline else vt_client.check_hash(att["sha256"])
        intel_results["hashes"].append({
            "filename": att["filename"],
            "sha256": att["sha256"],
            "intel": intel,
        })

    assessment = evaluate_risk(parsed, intel_results)
    md_report = render_markdown_report(str(eml_path), parsed, intel_results, assessment)

    out_path = Path(args.output)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(md_report, encoding="utf-8")

    if args.json:
        json_path = out_path.with_suffix(".json")
        full_payload = {
            "source_file": str(eml_path),
            "assessment": assessment,
            "parsed": parsed,
            "threat_intel": intel_results,
        }
        json_path.write_text(json.dumps(full_payload, indent=2), encoding="utf-8")

    print(f"[+] Scanning: {eml_path}")
    print(f"[+] Extracted: {len(intel_results['ips'])} IP(s) | {len(intel_results['urls'])} URL(s) | {len(intel_results['hashes'])} Attachment(s)")
    print(f"[+] Verdict: {assessment['verdict']} (Score: {assessment['risk_score']}/100)")
    print(f"[+] Markdown Report: {out_path}")
    if args.json:
        print(f"[+] JSON Report: {out_path.with_suffix('.json')}")


if __name__ == "__main__":
    main()
