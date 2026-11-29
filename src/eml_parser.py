import email
from email import policy
from email.utils import parseaddr
import hashlib
import ipaddress
import re
from typing import Any, Dict, List


URL_REGEX = re.compile(r"https?://[^\s<>\"'\]\)]+", re.IGNORECASE)
IPV4_REGEX = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def defang_ioc(value: str) -> str:
    return value.replace("http://", "hxxp://").replace("https://", "hxxps://").replace(".", "[.]")


def is_public_ipv4(ip_str: str) -> bool:
    try:
        ip_obj = ipaddress.ip_address(ip_str)
        return ip_obj.version == 4 and ip_obj.is_global
    except ValueError:
        return False


def parse_eml_file(file_path: str) -> Dict[str, Any]:
    with open(file_path, "rb") as f:
        msg = email.message_from_binary_file(f, policy=policy.default)

    from_name, from_addr = parseaddr(msg.get("From", ""))
    reply_name, reply_addr = parseaddr(msg.get("Reply-To", ""))
    return_path = msg.get("Return-Path", "").strip("<> ")

    auth_results = " | ".join(msg.get_all("Authentication-Results", []))
    received_headers = msg.get_all("Received", [])

    public_ips: List[str] = []
    for header in reversed(received_headers):
        for match in IPV4_REGEX.findall(header):
            if is_public_ipv4(match) and match not in public_ips:
                public_ips.append(match)

    auth_status = {
        "spf": _extract_auth_mechanism(auth_results, "spf"),
        "dkim": _extract_auth_mechanism(auth_results, "dkim"),
        "dmarc": _extract_auth_mechanism(auth_results, "dmarc"),
    }

    body_chunks: List[str] = []
    attachments: List[Dict[str, Any]] = []

    for part in msg.walk():
        content_disposition = part.get_content_disposition()
        filename = part.get_filename()

        if content_disposition == "attachment" or filename:
            payload = part.get_payload(decode=True) or b''
            sha256_hash = hashlib.sha256(payload).hexdigest()
            attachments.append({
                "filename": filename or "unnamed_attachment",
                "content_type": part.get_content_type(),
                "size_bytes": len(payload),
                "sha256": sha256_hash,
            })
        elif part.get_content_type() in ("text/plain", "text/html"):
            try:
                body_chunks.append(part.get_content())
            except Exception:
                raw = part.get_payload(decode=True) or b''
                body_chunks.append(raw.decode("utf-8", errors="replace"))

    full_body = "\n".join(body_chunks)
    urls = sorted(set(URL_REGEX.findall(full_body)))

    from_domain = from_addr.split("@")[-1].lower() if "@" in from_addr else ""
    reply_domain = reply_addr.split("@")[-1].lower() if "@" in reply_addr else ""
    reply_mismatch = bool(reply_domain and from_domain and reply_domain != from_domain)

    return {
        "headers": {
            "subject": msg.get("Subject", "(No Subject)"),
            "date": msg.get("Date", ""),
            "from_display": from_name,
            "from_address": from_addr,
            "reply_to_address": reply_addr,
            "return_path": return_path,
            "reply_to_mismatch": reply_mismatch,
            "authentication": auth_status,
        },
        "network_iocs": {
            "originating_ips": public_ips,
            "urls": urls,
        },
        "attachments": attachments,
    }


def _extract_auth_mechanism(auth_header: str, mechanism: str) -> str:
    match = re.search(rf"\b{mechanism}=(pass|fail|softfail|neutral|none|temperror|permerror)\b", auth_header, re.IGNORECASE)
    return match.group(1).lower() if match else "missing"
