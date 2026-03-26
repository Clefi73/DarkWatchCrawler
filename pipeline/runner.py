"""
⠀⠀⠀⠀⢀⠴⣲⣯⣉⣽⣿⡛⠻⣶⠖⢒⢶⣦⣄⠀⠀⠀⠀⠀
⠀⠀⢀⡴⢁⡜⠉⠋⠉⠹⠉⠱⡄⠙⢦⣼⣾⣿⣿⣧⠀⠀⠀⠀
⠀⢀⡞⢀⡞⢀⡄⠀⠀⢀⢸⠀⠹⡀⠈⣟⠿⣿⣿⣟⣉⡇⠀⠀
⣴⣫⠀⢸⢠⣾⡇⢠⠀⢸⢰⢆⠀⡇⠀⢹⣿⣿⣿⣿⣌⡇⠀⠀
⠀⠀⢀⡼⢻⠛⢿⡾⠦⣿⣿⣿⣷⡇⠀⢸⠁⣯⣿⠛⡹⠛⣦⠀
⠀⢰⢨⠀⠈⢓⢺⢁⣀⠀⢿⢀⣼⠃⠀⣸⣠⠃⣇⡴⠁⠀⢸⡇
⠀⠘⣎⢓⢤⣄⣀⣉⡉⣁⣀⣠⣿⡆⢠⠟⠁⠀⠘⠁⠀⠀⢸⡇
⠀⠀⠈⢺⡿⠇⡀⠉⠉⠉⠉⢉⣼⡡⠋⠀⠀⢀⣴⠀⠀⣠⠟⠀
⠀⠀⠀⠀⢷⡀⢻⡶⣤⣤⠀⠀⠀⠀⣀⣤⡴⠛⡇⠀⠀⡏⠀⠀
⠀⠀⠀⠀⠈⠳⠼⠃⠀⠈⢧⡀⠀⠀⡇⠀⠀⠀⠻⣄⣀⡟⠀⠀
⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠈⠙⠶⠾⠁⠀⠀⠀⠀⠈⠉⠀⠀⠀

실행 방법:
    python -m pipeline.runner                                            # 전체 실행
    python -m pipeline.runner --no-vt                                    # VT 검증 없이 수집만
    python -m pipeline.runner --no-tor --no-vt                           # Ahmia 수집만
    python -m pipeline.runner --seeds-file 파일명.txt --no-vt            # 시드 URL 포함
    python -m pipeline.runner --seeds-only 파일명.txt --no-vt            # 시드 URL만 처리 (Ahmia 생략)
    python -m pipeline.runner --categories ransomware credentials
    python -m pipeline.runner --max-iocs 숫자                            # 사이트당 IOC 검증 수
    python -m pipeline.runner --max-sites 숫자                           # 테스트용 사이트 수 제한

다중 Tor 인스턴스 사용:
    collector/config.py 의 TOR_SOCKS_PORTS 에 포트를 추가하면 자동으로 분산 처리됨
    예) TOR_SOCKS_PORTS = [9150, 9152, 9154, 9156, 9158]

시드 URL 파일 지원 형식:
    "abc123.onion",          < 크롤러 쉼표 형식
    abc123.onion             < 따옴표/쉼표 없는 형식
    http://abc123.onion/     < http:// 포함 형식
    ["abc123.onion", ...]    < JSON 배열 형식

출력 파일: pipeline/output/results_YYYYMMDD_HHMMSS.json
"""

import argparse
import asyncio
import json
import logging
import os
import re
import sys
import time
from datetime import datetime, timezone

from collector.ahmia_collector import AhmiaCollector
from collector import config as collector_config
from pipeline.enricher import (
    async_fetch_and_extract,
    async_validate_tor,
    extract_onion_urls,
    fetch_onion_page,
    run_vt_for_site,
)
from pipeline.tor_pool import TorProxyPool
from virustotal.vt_client import VTClient
from virustotal import config as vt_config

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)-7s %(message)s",
    datefmt="%H:%M:%S",
)
logger = logging.getLogger(__name__)

OUTPUT_DIR = os.path.join(os.path.dirname(__file__), "output")

_ONION_RE = re.compile(r'[a-z2-7]{16,56}\.onion')


# 시드 파일 로더

def load_seeds(filepath: str) -> list[dict]:
    if not os.path.exists(filepath):
        logger.error("시드 파일을 찾을 수 없습니다: %s", filepath)
        return []

    with open(filepath, encoding="utf-8") as f:
        content = f.read()

    addresses = _ONION_RE.findall(content)
    if not addresses:
        logger.warning("시드 파일에서 .onion 주소를 찾지 못했습니다: %s", filepath)
        return []

    seen: set[str] = set()
    sites: list[dict] = []
    for addr in addresses:
        url = f"http://{addr}/"
        if url not in seen:
            seen.add(url)
            sites.append({"url": url, "category": "unknown", "source": "seed", "keyword": ""})

    logger.info("시드 파일 로드 완료: %d개 주소 (%s)", len(sites), filepath)
    return sites


# STEP 1 : 주소 수집 (동기 — Ahmia 레이트 리밋)

def step_collect(
    categories: list[str] | None,
    max_sites: int | None,
    seeds_file: str | None = None,
    seeds_only: bool = False,
) -> list[dict]:
    logger.info("=" * 55)
    logger.info("STEP 1 — 주소 수집")
    logger.info("=" * 55)

    results: list[dict] = []
    seen: set[str] = set()

    def _merge(new_sites: list[dict]) -> None:
        for s in new_sites:
            if s["url"] not in seen:
                seen.add(s["url"])
                results.append(s)

    if not seeds_only:
        collector = AhmiaCollector()
        if categories:
            for cat in categories:
                keywords = collector_config.CATEGORY_KEYWORDS.get(cat, [])
                if not keywords:
                    logger.warning("알 수 없는 카테고리: %s", cat)
                    continue
                for kw in keywords:
                    _merge(collector.collect_keyword(kw, cat))
        else:
            _merge(collector.collect_all_categories())
        logger.info("Ahmia 수집: %d개", len(results))

    if seeds_file:
        before = len(results)
        _merge(load_seeds(seeds_file))
        logger.info("시드 URL 추가: %d개 (중복 제외)", len(results) - before)

    if max_sites:
        results = results[:max_sites]

    logger.info("총 수집 완료: %d개 주소", len(results))
    return results


# STEP 2 : Tor 검증

async def step_tor_validate(sites: list[dict], pool: TorProxyPool) -> list[dict]:
    logger.info("=" * 55)
    logger.info("STEP 2 — Tor 접속 검증 (%d개, %d개 프록시 병렬)", len(sites), len(pool))
    logger.info("=" * 55)

    sem = asyncio.Semaphore(len(pool) * 3)  # 프록시당 최대 3 동시 연결

    async def check_one(site: dict) -> dict:
        async with sem:
            session = await pool.get_session()
            alive = await async_validate_tor(site["url"], session)
            site["tor_alive"] = alive
            logger.info("  %s → %s", site["url"], "ALIVE" if alive else "DEAD")
            return site

    results = list(await asyncio.gather(*[check_one(s) for s in sites]))
    alive_count = sum(1 for s in results if s.get("tor_alive"))
    logger.info("Tor 검증 완료: %d/%d 온라인", alive_count, len(results))
    return results


# STEP 3 : 보강 (페이지 fetch 병렬 + VT 순차)

async def step_enrich(
    sites: list[dict],
    vt_client: VTClient,
    pool: TorProxyPool,
    max_iocs: int,
) -> list[dict]:
    logger.info("=" * 55)
    logger.info("STEP 3 — 페이지 fetch (병렬) + IOC/VT 검증 (순차)")
    logger.info("  사이트당 최대 %d개 IOC 검증", max_iocs)
    logger.info("=" * 55)

    sem = asyncio.Semaphore(len(pool) * 3)

    async def fetch_one(site: dict) -> dict:
        async with sem:
            session = await pool.get_session()
            return await async_fetch_and_extract(site, session)

    # 1단계: 모든 페이지 병렬 fetch
    logger.info("  페이지 병렬 fetch 중...")
    sites = list(await asyncio.gather(*[fetch_one(s) for s in sites]))

    # 2단계: VT 조회 순차 실행 (API 레이트 리밋 준수)
    logger.info("  VT 조회 시작 (순차)...")
    for i, site in enumerate(sites, 1):
        if site.get("_raw_iocs"):
            logger.info("[%d/%d] VT: %s", i, len(sites), site["url"])
            sites[i - 1] = await asyncio.to_thread(run_vt_for_site, site, vt_client, max_iocs)
        else:
            site.setdefault("iocs", [])
            site.pop("_raw_iocs", None)

    logger.info("보강 완료")
    return sites


# STEP 3b : 주소 확장 (발견된 .onion 링크 재처리)

async def step_expand(
    sites: list[dict],
    existing_urls: set[str],
    pool: TorProxyPool,
    use_vt: bool,
    vt_client: VTClient | None,
    max_iocs: int,
) -> list[dict]:
    logger.info("=" * 55)
    logger.info("STEP 3b — 페이지 내 .onion 주소 확장")
    logger.info("=" * 55)

    seen = set(existing_urls)
    new_sites: list[dict] = []

    for site in sites:
        # VT 보강이 실행된 경우 이미 found_onions 채워짐 → 재사용
        # VT 없이 실행된 경우 alive 사이트에서 직접 fetch
        onion_urls: list[str] = site.get("found_onions") or []
        if not onion_urls and site.get("tor_alive"):
            html = await asyncio.to_thread(fetch_onion_page, site["url"])
            if html:
                onion_urls = extract_onion_urls(html, site["url"])

        for url in onion_urls:
            if url not in seen:
                seen.add(url)
                new_sites.append({
                    "url":           url,
                    "category":      site.get("category", "unknown"),
                    "source":        "expanded",
                    "keyword":       "",
                    "expanded_from": site["url"],
                })

    if not new_sites:
        logger.info("새로 발견된 주소 없음")
        return []

    logger.info("새 주소 %d개 발견 — 처리 시작", len(new_sites))

    new_sites = await step_tor_validate(new_sites, pool)

    if use_vt and vt_client:
        new_sites = await step_enrich(new_sites, vt_client, pool, max_iocs)
    else:
        for s in new_sites:
            s["page_fetched"] = False
            s["iocs"] = []
            s["found_onions"] = []

    logger.info("확장 완료: %d개 추가", len(new_sites))
    return new_sites


# STEP 4 : 저장

def step_save(sites: list[dict], use_tor: bool, use_vt: bool) -> str:
    os.makedirs(OUTPUT_DIR, exist_ok=True)

    timestamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    filepath = os.path.join(OUTPUT_DIR, f"results_{timestamp}.json")

    category_counts: dict[str, int] = {}
    for s in sites:
        cat = s.get("category", "unknown")
        category_counts[cat] = category_counts.get(cat, 0) + 1

    output = {
        "collected_at": datetime.now(timezone.utc).isoformat(),
        "pipeline": {
            "tor_validation": use_tor,
            "vt_enrichment":  use_vt,
            "total_sites":    len(sites),
            "alive_sites":    sum(1 for s in sites if s.get("tor_alive", False)),
            "by_category":    category_counts,
        },
        "sites": sites,
    }

    with open(filepath, "w", encoding="utf-8") as f:
        json.dump(output, f, ensure_ascii=False, indent=2)

    logger.info("저장 완료: %s", filepath)
    return filepath


# 메인

async def async_run(args: argparse.Namespace) -> None:
    start_time = time.monotonic()

    seeds_file = getattr(args, "seeds_file", None)
    seeds_only = getattr(args, "seeds_only", False)

    logger.info("DarkWatch 수집 파이프라인 시작 (비동기 / Tor 인스턴스: %d개)",
                len(collector_config.TOR_PROXIES))
    logger.info("  Tor 검증 : %s", "ON" if not args.no_tor else "OFF")
    logger.info("  VT 보강  : %s", "ON" if not args.no_vt else "OFF")
    if seeds_only:
        logger.info("  수집 소스: 시드 파일만 (%s)", seeds_file)
    elif seeds_file:
        logger.info("  수집 소스: Ahmia + 시드 파일 (%s)", seeds_file)
    if args.categories:
        logger.info("  카테고리 : %s", ", ".join(args.categories))

    if not args.no_vt and not vt_config.VT_API_KEY:
        logger.error(
            "VT_API_KEY가 설정되지 않았습니다.\n"
            "  .env 파일에 VT_API_KEY=<키> 를 추가하거나\n"
            "  --no-vt 옵션으로 VT 검증을 건너뛰세요."
        )
        sys.exit(1)

    # Step 1: 수집 (동기)
    sites = step_collect(args.categories, args.max_sites, seeds_file, seeds_only)
    if not sites:
        logger.warning("수집된 주소가 없습니다. 종료합니다.")
        return

    vt_client = VTClient() if not args.no_vt else None

    if args.no_tor:
        # Tor 없이 실행 — 검증/fetch 생략
        for s in sites:
            s["tor_alive"] = None
            s["page_fetched"] = False
            s["iocs"] = []
            s["found_onions"] = []
    else:
        async with TorProxyPool(collector_config.TOR_PROXIES) as pool:
            # Step 2: Tor 검증
            sites = await step_tor_validate(sites, pool)

            # Step 3: 보강
            if not args.no_vt:
                sites = await step_enrich(sites, vt_client, pool, args.max_iocs)
            else:
                for s in sites:
                    s["page_fetched"] = False
                    s["iocs"] = []
                    s["found_onions"] = []

            # Step 3b: 주소 확장
            existing_urls = {s["url"] for s in sites}
            expanded = await step_expand(
                sites,
                existing_urls,
                pool,
                use_vt=not args.no_vt,
                vt_client=vt_client,
                max_iocs=args.max_iocs,
            )
            sites.extend(expanded)

    # Step 4: 저장
    filepath = step_save(sites, use_tor=not args.no_tor, use_vt=not args.no_vt)

    elapsed = time.monotonic() - start_time
    logger.info("=" * 55)
    logger.info("파이프라인 완료 (소요: %.0f초)", elapsed)
    logger.info("결과 파일: %s", filepath)
    logger.info("=" * 55)


def run(args: argparse.Namespace) -> None:
    asyncio.run(async_run(args))


def main() -> None:
    parser = argparse.ArgumentParser(
        description="DarkWatch 수집 파이프라인 — Ahmia + VirusTotal (비동기)"
    )
    parser.add_argument("--no-tor", action="store_true", help="Tor 접속 검증 건너뜀")
    parser.add_argument("--no-vt",  action="store_true", help="VirusTotal IOC 검증 건너뜀")
    parser.add_argument(
        "--categories", nargs="+",
        choices=list(collector_config.CATEGORY_KEYWORDS.keys()),
        help="수집할 카테고리 지정 (기본: 전체)",
        metavar="CATEGORY",
    )
    parser.add_argument("--max-iocs",  type=int, default=3,    help="사이트당 VT 검증 최대 IOC 수 (기본값: 3)")
    parser.add_argument("--max-sites", type=int, default=None, help="테스트용 최대 사이트 수 제한")
    parser.add_argument("--seeds-file", type=str, default=None, metavar="FILE",
                        help="시드 URL 파일 경로 (Ahmia 결과와 병합)")
    parser.add_argument("--seeds-only", type=str, default=None, metavar="FILE",
                        help="시드 파일만 처리 (Ahmia 수집 생략)")
    args = parser.parse_args()

    if args.seeds_only:
        args.seeds_file = args.seeds_only
        args.seeds_only = True
    else:
        args.seeds_only = False

    run(args)


if __name__ == "__main__":
    main()
