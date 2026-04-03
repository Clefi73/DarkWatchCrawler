# DarkWatchCrawler

  다크웹 위협 인텔리전스 수집 파이프라인.

  Ahmia 검색 엔진에서 `.onion` 주소를 수집하고, Tor를 통해 접근성을 검증한 뒤, VirusTotal API로 IOC(침해 지표)를
  분석합니다.

  ## 구조

  collector/   - Ahmia 검색 및 .onion URL 수집
  pipeline/    - Tor 검증 · 콘텐츠 추출 · IOC 분석 파이프라인
  virustotal/  - VirusTotal API 클라이언트
  tests/       - 테스트

  ## 파이프라인 흐름

  1. Collect   Ahmia 키워드 검색 → .onion URL 수집
  2. Validate  Tor SOCKS5 프록시풀로 접근 가능 여부 확인
  3. Enrich    페이지 크롤링 → IOC 추출 → VirusTotal 검증
  4. Expand    페이지 내 신규 .onion 주소 재귀 수집
  5. Output    결과 JSON 저장

  ## 사전 요구사항

  - Python 3.10+
  - Tor 프로세스 실행 중 (SOCKS5 포트: 9150, 9152, 9154, 9156, 9158, 9160)
  - VirusTotal API 키

  ## 설치

  ```bash
  pip install -r requirements.txt

  실행

  python -m pipeline.runner [옵션]

  ┌──────────────────┬───────────────────────────────────┐
  │       옵션       │               설명                │
  ├──────────────────┼───────────────────────────────────┤
  │ --categories     │ 수집할 카테고리 (기본: 전체)      │
  ├──────────────────┼───────────────────────────────────┤
  │ --no-tor-check   │ Tor 접근성 검증 생략              │
  ├──────────────────┼───────────────────────────────────┤
  │ --no-virustotal  │ VirusTotal 검증 생략              │
  ├──────────────────┼───────────────────────────────────┤
  │ --limit N        │ 테스트용 URL 수 제한              │
  ├──────────────────┼───────────────────────────────────┤
  │ --seed-file PATH │ 초기 URL 목록 파일 (CSV/JSON/TXT) │
  └──────────────────┴───────────────────────────────────┘

  키워드 카테고리

  ┌────────────────┬───────────────────────────────────────────┐
  │    카테고리    │                  키워드                   │
  ├────────────────┼───────────────────────────────────────────┤
  │ ransomware     │ ransomware, leaked data, victim           │
  ├────────────────┼───────────────────────────────────────────┤
  │ credentials    │ combolist, credentials dump, stealer logs │
  ├────────────────┼───────────────────────────────────────────┤
  │ hacking_forums │ hacking forum, exploit, zero-day          │
  ├────────────────┼───────────────────────────────────────────┤
  │ dark_markets   │ darkmarket, carding, stolen cards         │
  └────────────────┴───────────────────────────────────────────┘

  설정

  collector/config.py 및 virustotal/config.py에서 설정값을 관리합니다.

  주의사항

  이 도구는 보안 연구 및 위협 인텔리전스 목적으로만 사용해야 합니다.
  다크웹 접근 및 관련 활동은 해당 국가의 법률을 준수하여 사용자 책임 하에 수행하십시오.

  라이선스

  MIT
