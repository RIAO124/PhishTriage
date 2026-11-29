# SOC Phishing Triage Report

- **Generated:** 2026-11-29 20:13:01 UTC
- **Source Artifact:** `samples\suspicious_invoice.eml`
- **Verdict:** **HIGH / MALICIOUS** (Risk Score: `90/100`)

## 1. Email Header & Authentication Summary
| Field | Value |
|---|---|
| **Subject** | OVERDUE INVOICE #88412 - Immediate Action Required |
| **Date** | Sun, 29 Nov 2026 14:09:45 +0000 |
| **From** | `billing@trusted-vendor-example.test` |
| **Reply-To** | `collections@evil-lookalike-domain.test` |
| **Return-Path** | `bounce@promo-mailer-xyz.test` |
| **Auth Checks** | SPF: `fail` / DKIM: `none` / DMARC: `fail` |

## 2. Key Detection Findings
- Reply-To domain mismatch (billing@trusted-vendor-example.test vs collections@evil-lookalike-domain.test)
- Email authentication failed: SPF=fail
- Email authentication failed: DMARC=fail
- High-risk attachment extension detected: Invoice_88412_Details.vbs

## 3. MITRE ATT&CK Mapping
- `T1566.001 - Phishing: Spearphishing Attachment`
- `T1566.002 - Phishing: Spearphishing Link / Spoofed Sender`

## 4. Extracted & Defanged IOCs (VirusTotal)
### Originating Public IPs
- `185[.]220[.]101[.]45` -> `{"status": "offline"}`

### URLs
- `hxxp://login-verify-billing-example[.]test/auth/session?id=88412` -> `{"status": "offline"}`

### Attachments (SHA-256)
- **Invoice_88412_Details.vbs** (`4fdfa602c922a048c5c0257e4437f46b203e43a18d6e1ccdbf9b151ef5cbd240`) -> `{"status": "offline"}`
