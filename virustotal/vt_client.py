import base64
import re
import time
import logging
from dataclasses import dataclass, field

import requests

from virustotal import config

logger = logging.getLogger(__name__)


@dataclass
class VTResult:
    ioc_type: str
    ioc_value: str
    malicious: int = 0
    suspicious: int = 0
    harmless: int = 0
    undetected: int = 0
    total_engines: int = 0
    permalink: str = ""
    tags: list[str] = field(default_factory=list)
    error: str = ""

    @property
    def is_error(self) -> bool:
        return bool(self.error)

    @property
    def threat_level(self) -> str:
        if self.is_error:
            return "unknown"
        if self.malicious >= 10:
            return "high"
        if self.malicious >= 3:
            return "medium"
        if self.malicious >= 1:
            return "low"
        return "clean"

    def summary(self) -> str:
        if self.is_error:
            return f"[ERROR] {self.ioc_value}: {self.error}"
        return (
            f"[{self.threat_level.upper():7s}] {self.ioc_value}\n"
            f"           악성:{self.malicious} 의심:{self.suspicious} "
            f"무해:{self.harmless} 미탐지:{self.undetected} "
            f"(총 {self.total_engines}개 엔진)"
        )


class VTClient:

    def __init__(self):
        self._session = requests.Session()
        self._last_request_time: float = 0.0

    def _wait_rate_limit(self) -> None:
        elapsed = time.monotonic() - self._last_request_time
        if elapsed < config.REQUEST_DELAY:
            time.sleep(config.REQUEST_DELAY - elapsed)

    def _get(self, endpoint: str) -> dict | None:
        self._wait_rate_limit()
        url = f"{config.VT_BASE_URL}{endpoint}"
        try:
            response = self._session.get(
                url,
                headers=config.get_headers(),
                timeout=config.REQUEST_TIMEOUT,
            )
            self._last_request_time = time.monotonic()
            if response.status_code == 404:
                return None
            if response.status_code == 429:
                logger.warning("레이트 리밋(429) — 60초 대기")
                time.sleep(60)
                return self._get(endpoint)
            response.raise_for_status()
            return response.json()
        except requests.exceptions.Timeout:
            logger.warning("타임아웃: %s", endpoint)
            return None
        except requests.exceptions.RequestException as exc:
            logger.warning("요청 실패 [%s]: %s", endpoint, exc)
            return None

    def _post(self, endpoint: str, data: dict) -> dict | None:
        self._wait_rate_limit()
        url = f"{config.VT_BASE_URL}{endpoint}"
        try:
            response = self._session.post(
                url,
                headers=config.get_headers(),
                data=data,
                timeout=config.REQUEST_TIMEOUT,
            )
            self._last_request_time = time.monotonic()
            response.raise_for_status()
            return response.json()
        except requests.exceptions.RequestException as exc:
            logger.warning("POST 실패 [%s]: %s", endpoint, exc)
            return None

    @staticmethod
    def _parse_stats(raw: dict, ioc_type: str, ioc_value: str, permalink: str = "") -> VTResult:
        try:
            attrs = raw["data"]["attributes"]
            stats = attrs.get("last_analysis_stats", {})
            return VTResult(
                ioc_type=ioc_type,
                ioc_value=ioc_value,
                malicious=stats.get("malicious", 0),
                suspicious=stats.get("suspicious", 0),
                harmless=stats.get("harmless", 0),
                undetected=stats.get("undetected", 0),
                total_engines=sum(stats.values()),
                permalink=permalink,
                tags=attrs.get("tags", []),
            )
        except (KeyError, TypeError) as exc:
            return VTResult(ioc_type=ioc_type, ioc_value=ioc_value, error=str(exc))

    def lookup_url(self, url: str) -> VTResult:
        url_id = base64.urlsafe_b64encode(url.encode()).rstrip(b"=").decode()
        raw = self._get(f"/urls/{url_id}")
        if raw is None:
            return VTResult(ioc_type="url", ioc_value=url, error="데이터 없음 또는 요청 실패")
        return self._parse_stats(raw, "url", url,
                                  f"https://www.virustotal.com/gui/url/{url_id}")

    def lookup_domain(self, domain: str) -> VTResult:
        raw = self._get(f"/domains/{domain}")
        if raw is None:
            return VTResult(ioc_type="domain", ioc_value=domain, error="데이터 없음 또는 요청 실패")
        return self._parse_stats(raw, "domain", domain,
                                  f"https://www.virustotal.com/gui/domain/{domain}")

    def lookup_ip(self, ip: str) -> VTResult:
        raw = self._get(f"/ip_addresses/{ip}")
        if raw is None:
            return VTResult(ioc_type="ip_address", ioc_value=ip, error="데이터 없음 또는 요청 실패")
        return self._parse_stats(raw, "ip_address", ip,
                                  f"https://www.virustotal.com/gui/ip-address/{ip}")

    def lookup_hash(self, file_hash: str) -> VTResult:
        raw = self._get(f"/files/{file_hash}")
        if raw is None:
            return VTResult(ioc_type="file", ioc_value=file_hash, error="데이터 없음 또는 요청 실패")
        return self._parse_stats(raw, "file", file_hash,
                                  f"https://www.virustotal.com/gui/file/{file_hash}")

    def submit_url(self, url: str, wait_secs: int = 20) -> VTResult:
        raw = self._post("/urls", data={"url": url})
        if raw is None:
            return VTResult(ioc_type="url", ioc_value=url, error="제출 실패")
        logger.info("URL 분석 제출 완료, %d초 대기 중...", wait_secs)
        time.sleep(wait_secs)
        return self.lookup_url(url)

    def lookup_ioc(self, ioc: str) -> VTResult:
        ioc = ioc.strip()
        if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", ioc):
            return self.lookup_ip(ioc)
        if re.match(r"^[0-9a-fA-F]{32}$", ioc) or \
           re.match(r"^[0-9a-fA-F]{40}$", ioc) or \
           re.match(r"^[0-9a-fA-F]{64}$", ioc):
            return self.lookup_hash(ioc)
        if ioc.startswith(("http://", "https://")):
            return self.lookup_url(ioc)
        return self.lookup_domain(ioc)
