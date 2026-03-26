import asyncio
import logging

import aiohttp
from aiohttp_socks import ProxyConnector

logger = logging.getLogger(__name__)


class TorProxyPool:

    def __init__(self, proxy_urls: list[str]) -> None:
        if not proxy_urls:
            raise ValueError("proxy_urls 가 비어 있습니다")
        self._urls = proxy_urls
        self._sessions: list[aiohttp.ClientSession] = []
        self._idx = 0
        self._lock = asyncio.Lock()

    async def __aenter__(self) -> "TorProxyPool":
        for url in self._urls:
            # aiohttp-socks는 socks5h 미지원 → socks5로 변환 (원격 DNS는 기본 동작)
            connector = ProxyConnector.from_url(url.replace("socks5h://", "socks5://"))
            self._sessions.append(aiohttp.ClientSession(connector=connector))
        logger.info("TorProxyPool 시작: %d개 프록시", len(self._sessions))
        return self

    async def __aexit__(self, *_) -> None:
        for s in self._sessions:
            await s.close()
        self._sessions.clear()

    async def get_session(self) -> aiohttp.ClientSession:
        async with self._lock:
            session = self._sessions[self._idx % len(self._sessions)]
            self._idx += 1
            return session

    def __len__(self) -> int:
        return len(self._sessions)
