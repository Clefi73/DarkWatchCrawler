import logging

import aiohttp
import requests
from bs4 import BeautifulSoup

from collector import config as collector_config
from collector.ahmia_collector import ONION_PATTERN
from pipeline.extractor import extract_iocs
from virustotal.vt_client import VTClient

logger = logging.getLogger(__name__)

# VT로 검증할 IOC 우선순위 (위험도 높은 것부터)
_IOC_PRIORITY = {"ip": 0, "hash": 1, "domain": 2}


# 동기 함수 (Ahmia 수집 등 비 Tor 경로에서 사용)

def fetch_onion_page(url: str, timeout: int = 15) -> str | None:
    try:
        response = requests.get(
            url,
            proxies=collector_config.TOR_PROXY,
            headers=collector_config.get_random_headers(),
            timeout=timeout,
        )
        response.raise_for_status()
        return response.text
    except Exception as exc:
        logger.debug("페이지 fetch 실패 [%s]: %s", url, exc)
        return None


def _extract_text(html: str) -> str:
    soup = BeautifulSoup(html, "lxml")
    for tag in soup(["script", "style"]):
        tag.decompose()
    return soup.get_text(" ")


def extract_onion_urls(html: str, source_url: str) -> list[str]:
    soup = BeautifulSoup(html, "lxml")
    text = soup.get_text(" ")
    for tag in soup.find_all(href=True):
        text += " " + tag["href"]

    seen: set[str] = set()
    urls: list[str] = []
    for address in ONION_PATTERN.findall(text):
        url = f"http://{address}/"
        if url not in seen and url != source_url:
            seen.add(url)
            urls.append(url)
    return urls


# 비동기 함수 (TorProxyPool 세션을 받아서 사용)

async def async_validate_tor(
    url: str,
    session: aiohttp.ClientSession,
    timeout: int = 15,
) -> bool:
    try:
        async with session.get(
            url,
            headers=collector_config.get_random_headers(),
            timeout=aiohttp.ClientTimeout(total=timeout),
        ) as resp:
            return resp.status == 200
    except Exception:
        return False


async def async_fetch_and_extract(
    site: dict,
    session: aiohttp.ClientSession,
    timeout: int = 20,
) -> dict:
    result = dict(site)
    result["page_fetched"] = False
    result["found_onions"] = []
    result["_raw_iocs"] = []

    if not site.get("tor_alive"):
        return result

    try:
        async with session.get(
            site["url"],
            headers=collector_config.get_random_headers(),
            timeout=aiohttp.ClientTimeout(total=timeout),
        ) as resp:
            resp.raise_for_status()
            html = await resp.text(errors="replace")
    except Exception as exc:
        logger.debug("async fetch 실패 [%s]: %s", site["url"], exc)
        return result

    result["page_fetched"] = True
    result["found_onions"] = extract_onion_urls(html, site["url"])
    result["_raw_iocs"] = extract_iocs(_extract_text(html))

    if result["found_onions"]:
        logger.info("  .onion 링크 %d개 발견: %s", len(result["found_onions"]), site["url"])

    return result


def run_vt_for_site(site: dict, vt_client: VTClient, max_iocs: int) -> dict:
    raw_iocs = site.pop("_raw_iocs", [])
    site["iocs"] = []

    if not raw_iocs:
        return site

    sorted_iocs = sorted(raw_iocs, key=lambda x: _IOC_PRIORITY.get(x["type"], 9))
    to_check = sorted_iocs[:max_iocs]

    logger.info("  IOC %d개 발견, %d개 VT 검증: %s", len(raw_iocs), len(to_check), site["url"])

    for ioc in to_check:
        vt_result = vt_client.lookup_ioc(ioc["value"])
        entry: dict = {
            "value":        ioc["value"],
            "type":         ioc["type"],
            "vt_malicious": vt_result.malicious,
            "vt_total":     vt_result.total_engines,
            "threat_level": vt_result.threat_level,
        }
        if "hash_type" in ioc:
            entry["hash_type"] = ioc["hash_type"]
        if vt_result.tags:
            entry["tags"] = vt_result.tags
        site["iocs"].append(entry)
        logger.info(
            "    %s [%s] → %s (악성: %d/%d)",
            ioc["value"], ioc["type"],
            vt_result.threat_level,
            vt_result.malicious, vt_result.total_engines,
        )

    return site


# 레거시 동기 enrich (단독 실행 / 테스트용)

def enrich_site(site: dict, vt_client: VTClient, max_iocs: int = 3) -> dict:
    result = dict(site)
    result["page_fetched"] = False
    result["iocs"] = []
    result["found_onions"] = []

    if not site.get("tor_alive", False):
        return result

    html = fetch_onion_page(site["url"])
    if html is None:
        return result

    result["page_fetched"] = True
    result["found_onions"] = extract_onion_urls(html, site["url"])

    raw_iocs = extract_iocs(_extract_text(html))
    if not raw_iocs:
        return result

    result["_raw_iocs"] = raw_iocs
    return run_vt_for_site(result, vt_client, max_iocs)
