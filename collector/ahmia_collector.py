import re
import time
import logging

import requests
from bs4 import BeautifulSoup

from collector import config

logger = logging.getLogger(__name__)

# .onion 주소 추출 정규식
ONION_PATTERN = re.compile(r'\b([a-z2-7]{16,56}\.onion)\b')


class AhmiaCollector:

    def __init__(self, session: requests.Session | None = None):
        self._session = session or requests.Session()

    def _delay(self) -> None:
        import random
        time.sleep(random.uniform(config.DELAY_MIN, config.DELAY_MAX))

    def search_page(self, keyword: str, page: int = 0) -> str | None:
        params = {"q": keyword, "page": page}
        try:
            response = self._session.get(
                config.AHMIA_BASE_URL,
                params=params,
                headers=config.get_random_headers(),
                timeout=config.REQUEST_TIMEOUT,
            )
            if response.status_code == 429:
                logger.warning("[%s] 레이트 리밋(429) — 60초 대기", keyword)
                time.sleep(60)
                return None
            if response.status_code == 403:
                logger.warning("[%s] 접근 거부(403)", keyword)
                return None
            response.raise_for_status()
            return response.text
        except requests.exceptions.Timeout:
            logger.warning("[%s] 요청 타임아웃 (page=%d)", keyword, page)
            return None
        except requests.exceptions.RequestException as exc:
            logger.warning("[%s] 요청 실패: %s", keyword, exc)
            return None

    def parse_onion_urls(self, html: str) -> list[str]:
        soup = BeautifulSoup(html, "lxml")
        text = soup.get_text(" ")
        for tag in soup.find_all(href=True):
            text += " " + tag["href"]

        seen: set[str] = set()
        urls: list[str] = []
        for address in ONION_PATTERN.findall(text):
            url = f"http://{address}/"
            if url not in seen:
                seen.add(url)
                urls.append(url)
        return urls

    def collect_keyword(
        self,
        keyword: str,
        category: str,
        max_pages: int | None = None,
    ) -> list[dict]:
        if max_pages is None:
            max_pages = config.MAX_PAGES_PER_KEYWORD

        results: list[dict] = []
        seen_urls: set[str] = set()

        for page in range(max_pages):
            logger.info("[%s/%s] page=%d 수집 중...", category, keyword, page)
            html = self.search_page(keyword, page)
            if html is None:
                break

            urls = self.parse_onion_urls(html)
            if not urls:
                logger.info("  결과 없음 — 조기 종료")
                break

            for url in urls:
                if url not in seen_urls:
                    seen_urls.add(url)
                    results.append({
                        "url":      url,
                        "category": category,
                        "source":   "ahmia",
                        "keyword":  keyword,
                    })

            logger.info("  %d개 발견", len(urls))
            if page < max_pages - 1:
                self._delay()

        return results

    def collect_all_categories(self) -> list[dict]:
        all_results: list[dict] = []
        seen_urls: set[str] = set()

        for category, keywords in config.CATEGORY_KEYWORDS.items():
            logger.info("=== 카테고리: %s ===", category)
            for keyword in keywords:
                sites = self.collect_keyword(keyword, category)
                for site in sites:
                    if site["url"] not in seen_urls:
                        seen_urls.add(site["url"])
                        all_results.append(site)
                self._delay()

        logger.info("전체 수집 완료: %d개 주소", len(all_results))
        return all_results


def validate_tor_access(
    url: str,
    tor_proxy: dict | None = None,
    timeout: int = 10,
) -> bool:
    if tor_proxy is None:
        tor_proxy = config.TOR_PROXY
    try:
        response = requests.get(
            url,
            proxies=tor_proxy,
            timeout=timeout,
            headers=config.get_random_headers(),
        )
        return response.status_code == 200
    except Exception as exc:
        logger.debug("Tor 접속 실패 [%s]: %s", url, exc)
        return False
