import argparse
import time

from collector import config
from collector.ahmia_collector import AhmiaCollector, validate_tor_access

PASS = "\033[92m[PASS]\033[0m"
WARN = "\033[93m[WARN]\033[0m"
INFO = "\033[94m[INFO]\033[0m"

# 카테고리별 테스트 키워드 (각 1개씩)
TEST_KEYWORDS = {
    "ransomware":   "ransomware",
    "credentials":  "combolist",
    "hacking":      "hacking forum",
    "dark_markets": "darkmarket",
}


def print_separator(title: str = "") -> None:
    line = "─" * 60
    if title:
        print(f"\n{line}\n  {title}\n{line}")
    else:
        print(line)


def test_single_search(
    collector: AhmiaCollector,
    category: str,
    keyword: str,
    pages: int = 1,
) -> list[dict]:
    print(f"\n{INFO} 키워드='{keyword}' (카테고리: {category})")
    sites = collector.collect_keyword(keyword, category, max_pages=pages)
    if not sites:
        print(f"  {WARN} .onion 주소를 찾지 못했습니다.")
        return []
    print(f"  {PASS} {len(sites)}개 .onion 주소 발견")
    for i, site in enumerate(sites[:5], 1):
        print(f"    {i}. {site['url']}")
    if len(sites) > 5:
        print(f"    ... 외 {len(sites) - 5}개")
    return sites


def test_pagination(collector: AhmiaCollector, keyword: str = "ransomware") -> None:
    print_separator("페이지네이션 테스트")
    html0 = collector.search_page(keyword, page=0)
    time.sleep(config.DELAY_MIN)
    html1 = collector.search_page(keyword, page=1)

    if html0 is None or html1 is None:
        print(f"  {WARN} 응답 없음 (연결 문제 또는 레이트 리밋)")
        return

    urls0 = set(collector.parse_onion_urls(html0))
    urls1 = set(collector.parse_onion_urls(html1))
    overlap = urls0 & urls1
    print(f"  page=0: {len(urls0)}개, page=1: {len(urls1)}개, 중복: {len(overlap)}개")
    if urls0 and urls1 and urls0 != urls1:
        print(f"  {PASS} 페이지네이션 정상 동작")
    else:
        print(f"  {WARN} 결과 없거나 두 페이지 동일")


def test_tor_validation(sites: list[dict], max_check: int = 3) -> None:
    print_separator("Tor 접속 검증")
    if not sites:
        print(f"  {WARN} 검증할 주소 없음")
        return

    alive = 0
    for site in sites[:max_check]:
        url = site["url"]
        print(f"  접속 시도: {url} ... ", end="", flush=True)
        ok = validate_tor_access(url, timeout=15)
        if ok:
            alive += 1
            print(f"{PASS} alive")
        else:
            print(f"{WARN} dead / 응답 없음")

    print(f"\n  결과: {alive}/{min(max_check, len(sites))} 온라인")
    if alive > 0:
        print(f"  {PASS} Tor 프록시 정상 동작")


def run_all_tests(use_tor: bool = True, pages: int = 1, single_keyword: str | None = None) -> None:
    print_separator("DarkWatch — Ahmia API 라이브 테스트")
    print(f"  Base URL : {config.AHMIA_BASE_URL}")
    print(f"  딜레이   : {config.DELAY_MIN}~{config.DELAY_MAX}초")
    print(f"  Tor 검증 : {'활성화 (127.0.0.1:9050)' if use_tor else '비활성화'}")

    collector = AhmiaCollector()
    all_sites: list[dict] = []

    print_separator("키워드 검색 테스트")
    keywords_to_test = (
        {"custom": single_keyword} if single_keyword else TEST_KEYWORDS
    )
    for category, keyword in keywords_to_test.items():
        sites = test_single_search(collector, category, keyword, pages=pages)
        all_sites.extend(sites)

    if not single_keyword:
        test_pagination(collector)

    if use_tor and all_sites:
        test_tor_validation(all_sites, max_check=3)

    print_separator("테스트 요약")
    print(f"  총 수집 주소 : {len(all_sites)}개")
    categories: dict[str, int] = {}
    for site in all_sites:
        categories[site["category"]] = categories.get(site["category"], 0) + 1
    for cat, cnt in categories.items():
        print(f"    {cat}: {cnt}개")
    status = PASS if all_sites else WARN
    msg = "Ahmia API 정상 동작 확인" if all_sites else "수집된 주소 없음 — 네트워크/차단 여부 확인 필요"
    print(f"\n  {status} {msg}\n")


def main() -> None:
    parser = argparse.ArgumentParser(description="Ahmia API 라이브 테스트")
    parser.add_argument("--no-tor",  action="store_true", help="Tor 접속 검증 건너뜀")
    parser.add_argument("--keyword", type=str, default=None, help="특정 키워드만 테스트")
    parser.add_argument("--pages",   type=int, default=1,    help="페이지 수 (기본값: 1)")
    args = parser.parse_args()
    run_all_tests(use_tor=not args.no_tor, pages=args.pages, single_keyword=args.keyword)


if __name__ == "__main__":
    main()
