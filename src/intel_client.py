import base64
import os
import time
from typing import Any, Dict, Optional
import requests


class VirusTotalClient:
    BASE_URL = "[https://www.virustotal.com/api/v3](https://www.virustotal.com/api/v3)"

    def __init__(self, api_key: Optional[str] = None, timeout: int = 10, rate_limit_delay: float = 0.0):
        self.api_key = api_key or os.getenv("VT_API_KEY", "").strip()
        self.timeout = timeout
        self.rate_limit_delay = rate_limit_delay

    def _get(self, endpoint: str) -> Dict[str, Any]:
        if not self.api_key or self.api_key.startswith("your_"):
            return {"status": "skipped", "reason": "VT_API_KEY not configured"}

        if self.rate_limit_delay > 0:
            time.sleep(self.rate_limit_delay)

        headers = {"x-apikey": self.api_key, "Accept": "application/json"}
        try:
            resp = requests.get(f"{self.BASE_URL}{endpoint}", headers=headers, timeout=self.timeout)
            if resp.status_code == 404:
                return {"status": "not_found", "malicious": 0, "suspicious": 0}
            if resp.status_code == 429:
                return {"status": "rate_limited", "reason": "VirusTotal API quota exceeded (4 req/min on free tier)"}
            if resp.status_code != 200:
                return {"status": "error", "http_code": resp.status_code}

            return {"status": "ok", "raw": resp.json()}
        except requests.RequestException as exc:
            return {"status": "error", "reason": str(exc)}

    def check_ip(self, ip_address: str) -> Dict[str, Any]:
        res = self._get(f"/ip_addresses/{ip_address}")
        if res.get("status") != "ok":
            return res

        attrs = res["raw"].get("data", {}).get("attributes", {})
        stats = attrs.get("last_analysis_stats", {})
        return {
            "status": "ok",
            "malicious": stats.get("malicious", 0),
            "suspicious": stats.get("suspicious", 0),
            "harmless": stats.get("harmless", 0),
            "country": attrs.get("country", "N/A"),
            "as_owner": attrs.get("as_owner", "N/A"),
        }

    def check_hash(self, sha256_hash: str) -> Dict[str, Any]:
        res = self._get(f"/files/{sha256_hash}")
        if res.get("status") != "ok":
            return res

        attrs = res["raw"].get("data", {}).get("attributes", {})
        stats = attrs.get("last_analysis_stats", {})
        return {
            "status": "ok",
            "malicious": stats.get("malicious", 0),
            "suspicious": stats.get("suspicious", 0),
            "harmless": stats.get("harmless", 0),
            "meaningful_name": attrs.get("meaningful_name", "N/A"),
        }

    def check_url(self, target_url: str) -> Dict[str, Any]:
        url_id = base64.urlsafe_b64encode(target_url.encode("utf-8")).decode("ascii").strip("=")
        res = self._get(f"/urls/{url_id}")
        if res.get("status") != "ok":
            return res

        attrs = res["raw"].get("data", {}).get("attributes", {})
        stats = attrs.get("last_analysis_stats", {})
        return {
            "status": "ok",
            "malicious": stats.get("malicious", 0),
            "suspicious": stats.get("suspicious", 0),
            "harmless": stats.get("harmless", 0),
        }
