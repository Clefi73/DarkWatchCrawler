import os
from dotenv import load_dotenv

# PowerShell의 `echo > .env` 는 UTF-16 LE로 저장됨.
# utf-8-sig(BOM 있는 UTF-8), utf-16 순서로 시도해 인코딩 문제를 자동 처리.
for _enc in ("utf-8", "utf-8-sig", "utf-16"):
    try:
        load_dotenv(encoding=_enc)
        break
    except (UnicodeDecodeError, Exception):
        continue

# API 설정
VT_API_KEY: str = os.getenv("VT_API_KEY", "")
VT_BASE_URL: str = "https://www.virustotal.com/api/v3"

# 레이트 리밋
RATE_LIMIT_PER_MIN: int = 4   # 분당 최대 요청 수
REQUEST_DELAY: float = 15.0   # 요청 간 대기 시간(초) — 60 / 4 = 15
REQUEST_TIMEOUT: int = 20     # 응답 타임아웃(초)


def get_headers() -> dict:
    if not VT_API_KEY:
        raise RuntimeError(
            "VT_API_KEY가 설정되지 않았습니다.\n"
            ".env 파일에 VT_API_KEY=<your_key> 를 추가하거나\n"
            "환경변수로 설정하세요."
        )
    return {
        "x-apikey": VT_API_KEY,
        "Accept": "application/json",
    }
