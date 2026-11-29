# PhishTriage CLI - Automated SOC Phishing & VirusTotal IOC Triage

A lightweight, modular Python CLI tool built for **SOC Tier 1/Tier 2 analysts** and **DFIR workflows** to automate the initial triage of suspicious `.eml` files. It safely extracts email headers, authentication results (`SPF`, `DKIM`, `DMARC`), originating public IPs, URLs, and in-memory attachment `SHA-256` hashes, enriches indicators via **VirusTotal API v3**, and outputs standardized **Markdown** and **JSON** incident reports mapped to **MITRE ATT&CK**.

## Key Features

- **Safe In-Memory Artifact Extraction:** Parses MIME email structures using Python's standard `email` library without writing potentially malicious attachments to disk.
- **Header & Spoofing Analysis:** Detects `From` vs. `Reply-To` domain mismatches and evaluates `SPF`, `DKIM`, and `DMARC` status from `Authentication-Results`.
- **Network Hop & IOC Filtering:** Extracts originating public IPv4 addresses from `Received` headers (automatically filtering RFC 1918 private ranges) alongside embedded URLs.
- **VirusTotal API v3 Enrichment:** Queries IP reputation, URL analysis stats, and file `SHA-256` hashes (hash-only lookup preserves OPSEC for sensitive attachments), with built-in `--free-tier` rate-limit pacing (`4 req/min`) and `--offline` mode.
- **Deterministic Risk Scoring & MITRE ATT&CK Mapping:** Assigns a `0-100` risk score (`LOW / BENIGN`, `MEDIUM / SUSPICIOUS`, `HIGH / MALICIOUS`) and maps indicators to relevant ATT&CK techniques (`T1566.001`, `T1566.002`, `T1204.001`, `T1204.002`).
- **Automatic IOC Defanging:** Neutralizes URLs (`hxxp://`) and IP addresses (`[.]`) in generated reports to prevent accidental clicks during analyst handoffs.

## Project Structure

```text
PhishTriage/
├── .env.example          # Environment variable template for VirusTotal API key
├── .gitignore            # Excludes secrets (.env), virtual environments, and generated reports
├── requirements.txt      # Minimal external dependencies (requests, python-dotenv)
├── README.md             # Project documentation
├── samples/
│   └── suspicious_invoice.eml
├── reports/
│   └── .gitkeep
├── src/
│   ├── __init__.py
│   ├── main.py           # CLI entry point (argparse)
│   ├── eml_parser.py     # Header, auth, URL, IP, and SHA-256 extraction
│   ├── intel_client.py   # VirusTotal API v3 client
│   └── reporter.py       # Risk scoring engine, MITRE mapping, and report generator
└── tests/
    ├── __init__.py
    └── test_parser.py    # Unit tests for defanging, IP filtering, and scoring
```

## Installation & Setup

1. **Clone the repository:**
   ```bash
   git clone https://github.com/<your-username>/PhishTriage.git
   cd PhishTriage
   ```

2. **Create a virtual environment and install dependencies:**
   ```bash
   python -m venv .venv
   # Windows:
   .venv\Scripts\activate
   # Linux/macOS:
   source .venv/bin/activate

   pip install -r requirements.txt
   ```

3. **Configure your VirusTotal API key:**
   ```bash
   cp .env.example .env
   ```
   Edit `.env` and set `VT_API_KEY=<your_virustotal_api_key>`.

## Usage

# Launch Desktop GUI

	python -m src.gui
```bash
# Run with VirusTotal enrichment (Free Tier rate-limit safe)
python -m src.main -f samples/suspicious_invoice.eml --json --free-tier

# Run in offline static mode (no external API calls)
python -m src.main -f samples/suspicious_invoice.eml --offline --json

# Run unit tests
python -m unittest discover -s tests
```

## Sample Output

```text
[+] Scanning: samples/suspicious_invoice.eml
[+] Extracted: 1 IP(s) | 1 URL(s) | 1 Attachment(s)
[+] Verdict: HIGH / MALICIOUS (Score: 90/100)
[+] Markdown Report: reports/triage_report.md
[+] JSON Report: reports/triage_report.json
```

## Disclaimer
This tool is intended strictly for educational purposes, defensive security operations, and authorized phishing triage. Always handle real phishing samples inside an isolated environment.
Built with the assistance of AI developer tools for boilerplate scaffolding and UI prototyping; all threat-detection logic, API integration, and security testing were designed and verified by the author.
