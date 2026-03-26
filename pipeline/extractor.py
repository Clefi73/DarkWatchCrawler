import re

# 정규식 패턴

_IPV4 = re.compile(
    r'\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}'
    r'(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b'
)

# .onion 은 제외, 영문 도메인만 (TLD 2~6자)
_DOMAIN = re.compile(
    r'\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)'
    r'+(?!onion\b)[a-zA-Z]{2,6}\b'
)

_HASH_MD5    = re.compile(r'\b[0-9a-fA-F]{32}\b')
_HASH_SHA1   = re.compile(r'\b[0-9a-fA-F]{40}\b')
_HASH_SHA256 = re.compile(r'\b[0-9a-fA-F]{64}\b')

# 노이즈 IP 제거 (사설망, 루프백, 브로드캐스트)
_PRIVATE_IP = re.compile(
    r'^(10\.|172\.(1[6-9]|2\d|3[01])\.|192\.168\.|127\.|0\.|255\.)'
)

# 노이즈 도메인 제거 (알려진 정상 도메인)
_ALLOWLIST_DOMAINS = {
    "google.com", "cloudflare.com", "mozilla.org",
    "w3.org", "jquery.com", "bootstrap.com",
}


def extract_ipv4(text: str) -> list[str]:
    found = _IPV4.findall(text)
    seen: set[str] = set()
    result: list[str] = []
    for ip in found:
        if ip not in seen and not _PRIVATE_IP.match(ip):
            seen.add(ip)
            result.append(ip)
    return result


def extract_domains(text: str) -> list[str]:
    found = _DOMAIN.findall(text)
    seen: set[str] = set()
    result: list[str] = []
    for domain in found:
        domain_lower = domain.lower()
        if domain_lower not in seen and domain_lower not in _ALLOWLIST_DOMAINS:
            seen.add(domain_lower)
            result.append(domain_lower)
    return result


def extract_hashes(text: str) -> list[dict]:
    seen: set[str] = set()
    result: list[dict] = []

    # SHA256 먼저 (64자) → SHA1(40자) → MD5(32자) 순으로 우선순위
    for pattern, hash_type in [
        (_HASH_SHA256, "sha256"),
        (_HASH_SHA1,   "sha1"),
        (_HASH_MD5,    "md5"),
    ]:
        for h in pattern.findall(text):
            h_lower = h.lower()
            # 짧은 패턴이 긴 패턴의 일부를 재매칭하지 않도록 길이 확인
            if h_lower not in seen:
                # SHA256 64자 안에 포함된 MD5/SHA1 부분 문자열 방지
                is_substring = any(h_lower in existing for existing in seen)
                if not is_substring:
                    seen.add(h_lower)
                    result.append({"value": h_lower, "hash_type": hash_type})

    return result


def extract_iocs(text: str) -> list[dict]:
    iocs: list[dict] = []

    for ip in extract_ipv4(text):
        iocs.append({"value": ip, "type": "ip"})

    for domain in extract_domains(text):
        iocs.append({"value": domain, "type": "domain"})

    for h in extract_hashes(text):
        iocs.append({"value": h["value"], "type": "hash", "hash_type": h["hash_type"]})

    return iocs
