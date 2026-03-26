import argparse
import sys

from virustotal import config
from virustotal.vt_client import VTClient, VTResult

PASS  = "\033[92m[PASS]\033[0m"
FAIL  = "\033[91m[FAIL]\033[0m"
INFO  = "\033[94m[INFO]\033[0m"
WARN  = "\033[93m[WARN]\033[0m"
HIGH  = "\033[91m"
MED   = "\033[93m"
LOW   = "\033[96m"
CLN   = "\033[92m"
RESET = "\033[0m"

# 테스트용 샘플 IOC (공개된 것만 사용)
SAMPLE_IOCS = {
    "url_malicious": "http://malware.testing.google.test/testing/malware/",
    "url_clean":     "https://www.google.com",
    "domain":        "google.com",
    "ip":            "8.8.8.8",
    "hash_malicious": "44d88612fea8a8f36de82e1278abb02f",  # EICAR 테스트 파일 MD5
}


def print_separator(title: str = "") -> None:
    line = "─" * 65
    if title:
        print(f"\n{line}\n  {title}\n{line}")
    else:
        print(line)


def colorize_result(result: VTResult) -> str:
    color_map = {"high": HIGH, "medium": MED, "low": LOW, "clean": CLN, "unknown": WARN}
    color = color_map.get(result.threat_level, RESET)
    return f"{color}{result.summary()}{RESET}"


def run_test(client: VTClient, label: str, ioc: str, ioc_type: str | None = None) -> VTResult:
    print(f"\n{INFO} [{label}] {ioc}")
    if ioc_type == "url":
        result = client.lookup_url(ioc)
    elif ioc_type == "domain":
        result = client.lookup_domain(ioc)
    elif ioc_type == "ip":
        result = client.lookup_ip(ioc)
    elif ioc_type == "hash":
        result = client.lookup_hash(ioc)
    else:
        result = client.lookup_ioc(ioc)

    print(f"  {colorize_result(result)}")
    if result.permalink:
        print(f"  상세: {result.permalink}")
    if result.tags:
        print(f"  태그: {', '.join(result.tags)}")
    return result


def run_all_tests() -> None:
    print_separator("DarkWatch — VirusTotal API 라이브 테스트")
    print(f"  API Base : {config.VT_BASE_URL}")
    print(f"  요청 딜레이: {config.REQUEST_DELAY}초 (무료 계정 레이트 리밋)")
    print(f"  예상 소요: ~{int(config.REQUEST_DELAY * len(SAMPLE_IOCS))}초")

    client = VTClient()
    results: list[VTResult] = []

    print_separator("URL 조회")
    results.append(run_test(client, "악성 URL (테스트)", SAMPLE_IOCS["url_malicious"], "url"))
    results.append(run_test(client, "정상 URL", SAMPLE_IOCS["url_clean"], "url"))

    print_separator("도메인 조회")
    results.append(run_test(client, "도메인", SAMPLE_IOCS["domain"], "domain"))

    print_separator("IP 주소 조회")
    results.append(run_test(client, "IP (Google DNS)", SAMPLE_IOCS["ip"], "ip"))

    print_separator("파일 해시 조회")
    results.append(run_test(client, "EICAR 테스트 파일 MD5", SAMPLE_IOCS["hash_malicious"], "hash"))

    print_separator("테스트 요약")
    ok = [r for r in results if not r.is_error]
    errors = [r for r in results if r.is_error]
    level_count: dict[str, int] = {}
    for r in ok:
        level_count[r.threat_level] = level_count.get(r.threat_level, 0) + 1

    print(f"  성공: {len(ok)}/{len(results)}개")
    for lv, cnt in level_count.items():
        print(f"    {lv}: {cnt}개")
    if errors:
        for r in errors:
            print(f"  오류: {r.ioc_value}: {r.error}")

    status = PASS if ok else FAIL
    msg = "VirusTotal API 정상 동작 확인" if ok else "모든 요청 실패 — API 키 및 네트워크 확인 필요"
    print(f"\n  {status} {msg}\n")


def main() -> None:
    parser = argparse.ArgumentParser(description="VirusTotal API 라이브 테스트")
    parser.add_argument("--ioc",    type=str, default=None,
                        help="조회할 IOC (URL/도메인/IP/해시)")
    parser.add_argument("--type",   type=str, default=None,
                        choices=["url", "domain", "ip", "hash"],
                        help="IOC 유형 강제 지정")
    parser.add_argument("--submit", action="store_true",
                        help="URL을 새로 분석 제출 (--ioc와 함께 사용)")
    args = parser.parse_args()

    if not config.VT_API_KEY:
        print(f"\n{FAIL} VT_API_KEY가 설정되지 않았습니다.")
        print("  .env 파일에 VT_API_KEY=your_api_key_here 를 추가하세요.")
        print("  무료 API 키 발급: https://www.virustotal.com/gui/join-us\n")
        sys.exit(1)

    if args.ioc:
        print_separator(f"IOC 조회: {args.ioc}")
        client = VTClient()
        if args.submit:
            result = client.submit_url(args.ioc)
            print(f"  {colorize_result(result)}\n")
        else:
            run_test(client, "단일 조회", args.ioc, args.type)
        print()
    else:
        run_all_tests()


if __name__ == "__main__":
    main()
