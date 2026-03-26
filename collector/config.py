import random

# Ahmia API
AHMIA_BASE_URL = "https://ahmia.fi/search/"
REQUEST_TIMEOUT = 15
DELAY_MIN = 2.0
DELAY_MAX = 3.0
MAX_PAGES_PER_KEYWORD = 3

# Tor 인스턴스 포트 목록
# Tor Browser 기본값: 9150
# Expert Bundle 추가 인스턴스는 아래에 계속 추가:
# 예) TOR_SOCKS_PORTS = [9150, 9152, 9154, 9156, 9158]
TOR_SOCKS_PORTS: list[int] = [9150, 9152, 9154, 9156, 9158, 9160]

TOR_PROXIES: list[str] = [f"socks5h://127.0.0.1:{p}" for p in TOR_SOCKS_PORTS]

# requests 호환용 (Ahmia 수집 등 동기 코드에서 사용)
TOR_PROXY = {
    "http":  TOR_PROXIES[0],
    "https": TOR_PROXIES[0],
}

# 카테고리별 수집 키워드
CATEGORY_KEYWORDS: dict[str, list[str]] = {
    "ransomware": [
        "ransomware",
        "leaked data",
        "victim",
    ],
    "credentials": [
        "combolist",
        "credentials dump",
        "stealer logs",
    ],
    "hacking_forums": [
        "hacking forum",
        "exploit",
        "zero-day",
    ],
    "dark_markets": [
        "darkmarket",
        "carding",
        "stolen cards",
    ],
}

# User-Agent 풀 (레이트 리밋 회피용 로테이션)
USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:123.0) Gecko/20100101 Firefox/123.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_3_1) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.3.1 Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/121.0.0.0 Safari/537.36 Edg/121.0.0.0",
    "Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:123.0) Gecko/20100101 Firefox/123.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
    "Mozilla/5.0 (X11; Linux x86_64; rv:122.0) Gecko/20100101 Firefox/122.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_2) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.2 Safari/605.1.15",
]


def get_random_headers() -> dict:
    return {
        "User-Agent": random.choice(USER_AGENTS),
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.5",
        "Accept-Encoding": "gzip, deflate, br",
        "Connection": "keep-alive",
    }
