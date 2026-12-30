"""Zero-dependency thread-safe HTTP/1.1 keep-alive connection pool.

Reuses persistent TCP + TLS connections across requests (with TCP_NODELAY,
shared SSLContext, optional gzip response decoding, and transparent single-retry
on stale keep-alive sockets) so remote MCP upstreams, LLM judge APIs, and
bundled stdio MCP servers avoid paying a fresh TCP + TLS handshake on every call.
"""

from __future__ import annotations

import gzip
import http.client
import socket
import ssl
import threading
import time
import urllib.error
import urllib.parse
from collections import deque
from dataclasses import dataclass
from typing import Any


@dataclass
class PooledHTTPResponse:
    status: int
    reason: str
    headers: http.client.HTTPMessage
    body: bytes

    def read(self) -> bytes:
        return self.body

    def __enter__(self) -> "PooledHTTPResponse":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        return None


class _PoolEntry:
    __slots__ = ("conn", "last_used")

    def __init__(self, conn: http.client.HTTPConnection, last_used: float) -> None:
        self.conn = conn
        self.last_used = last_used


_CROSS_ORIGIN_STRIP_HEADERS = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "cookie",
        "x-api-key",
        "apikey",
        "x-signet-host",
        "x-goog-api-key",
        "xi-api-key",
        "host",
    }
)
_REDIRECT_BODY_HEADERS = frozenset({"content-length", "content-type", "transfer-encoding"})


class HTTPConnectionPool:
    """Thread-safe per-(scheme, host, port) HTTP/1.1 keep-alive connection pool."""

    def __init__(
        self,
        *,
        max_per_host: int = 8,
        max_hosts: int = 64,
        idle_ttl_seconds: float = 45.0,
        ssl_context: ssl.SSLContext | None = None,
    ) -> None:
        self._max_per_host = max(1, int(max_per_host))
        self._max_hosts = max(1, int(max_hosts))
        self._idle_ttl = max(1.0, float(idle_ttl_seconds))
        self._sweep_interval = min(self._idle_ttl, 30.0)
        self._last_sweep = 0.0
        self._ssl_ctx = ssl_context
        self._ssl_lock = threading.Lock()
        self._lock = threading.Lock()
        self._pools: dict[tuple[str, str, int], deque[_PoolEntry]] = {}

    def _get_ssl_context(self) -> ssl.SSLContext:
        ctx = self._ssl_ctx
        if ctx is not None:
            return ctx
        with self._ssl_lock:
            if self._ssl_ctx is None:
                self._ssl_ctx = ssl.create_default_context()
            return self._ssl_ctx

    @staticmethod
    def _configure_socket(conn: http.client.HTTPConnection, timeout: float) -> None:
        conn.timeout = timeout
        sock = conn.sock
        if sock is not None:
            try:
                sock.settimeout(timeout)
                sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            except OSError:
                pass

    @staticmethod
    def _close_quietly(conn: http.client.HTTPConnection) -> None:
        try:
            conn.close()
        except Exception:
            pass

    def _sweep_idle_locked(self, now: float, *, force: bool = False) -> list[http.client.HTTPConnection]:
        """Collect expired/dead connections across ALL host pools and cap total distinct hosts."""
        if not force and (now - self._last_sweep) < self._sweep_interval and len(self._pools) <= self._max_hosts:
            return []
        self._last_sweep = now
        stale: list[http.client.HTTPConnection] = []
        empty_keys: list[tuple[str, str, int]] = []
        for pool_key, q in self._pools.items():
            kept: deque[_PoolEntry] = deque()
            while q:
                entry = q.popleft()
                if (now - entry.last_used) <= self._idle_ttl and entry.conn.sock is not None:
                    kept.append(entry)
                else:
                    stale.append(entry.conn)
            if kept:
                q.extend(kept)
            else:
                empty_keys.append(pool_key)
        for pool_key in empty_keys:
            self._pools.pop(pool_key, None)
        while len(self._pools) > self._max_hosts:
            oldest_key = min(
                self._pools,
                key=lambda pk: self._pools[pk][-1].last_used if self._pools[pk] else 0.0,
            )
            old_q = self._pools.pop(oldest_key, None)
            if old_q:
                while old_q:
                    stale.append(old_q.popleft().conn)
        return stale

    def sweep_idle(self, *, now: float | None = None) -> int:
        """Close and remove expired idle sockets across all cached hosts. Returns count closed."""
        ts = time.monotonic() if now is None else float(now)
        with self._lock:
            stale = self._sweep_idle_locked(ts, force=True)
        for conn in stale:
            self._close_quietly(conn)
        return len(stale)

    def _acquire(self, key: tuple[str, str, int], timeout: float) -> tuple[http.client.HTTPConnection, bool]:
        """Return (connection, is_reused)."""
        now = time.monotonic()
        stale: list[http.client.HTTPConnection] = []
        chosen: http.client.HTTPConnection | None = None
        with self._lock:
            stale.extend(self._sweep_idle_locked(now))
            q = self._pools.get(key)
            if q:
                while q:
                    entry = q.pop()  # LIFO keeps the hottest socket warm
                    if (now - entry.last_used) <= self._idle_ttl and entry.conn.sock is not None:
                        chosen = entry.conn
                        break
                    stale.append(entry.conn)
                if not q:
                    self._pools.pop(key, None)
        for conn in stale:
            self._close_quietly(conn)
        if chosen is not None:
            self._configure_socket(chosen, timeout)
            return chosen, True

        scheme, host, port = key
        if scheme == "https":
            conn = http.client.HTTPSConnection(host, port, timeout=timeout, context=self._get_ssl_context())
        else:
            conn = http.client.HTTPConnection(host, port, timeout=timeout)
        return conn, False

    def _release(self, key: tuple[str, str, int], conn: http.client.HTTPConnection) -> None:
        if conn.sock is None:
            self._close_quietly(conn)
            return
        now = time.monotonic()
        to_close: list[http.client.HTTPConnection] = []
        with self._lock:
            q = self._pools.get(key)
            if q is None:
                q = deque()
                self._pools[key] = q
            q.append(_PoolEntry(conn, now))
            while len(q) > self._max_per_host:
                to_close.append(q.popleft().conn)
            to_close.extend(self._sweep_idle_locked(now))
        for stale_conn in to_close:
            self._close_quietly(stale_conn)

    def request(
        self,
        url: str,
        *,
        method: str = "GET",
        headers: dict[str, str] | None = None,
        body: bytes | None = None,
        timeout: float = 30.0,
        raise_for_status: bool = True,
        allow_gzip: bool = True,
        max_redirects: int = 3,
    ) -> PooledHTTPResponse:
        """Execute an HTTP/1.1 request reusing keep-alive sockets when possible."""
        current_url = url
        current_method = method.upper()
        current_body = body
        redirects_left = max(0, int(max_redirects))

        while True:
            parsed = urllib.parse.urlsplit(current_url)
            scheme = (parsed.scheme or "http").lower()
            if scheme not in ("http", "https"):
                raise ValueError(f"Unsupported URL scheme: {scheme!r}")
            host = parsed.hostname or ""
            if not host:
                raise ValueError(f"URL missing host: {current_url!r}")
            port = parsed.port or (443 if scheme == "https" else 80)
            target = parsed.path or "/"
            if parsed.query:
                target = f"{target}?{parsed.query}"

            req_headers = dict(headers or {})
            lower_keys = {k.lower() for k in req_headers}
            if "connection" not in lower_keys:
                req_headers["Connection"] = "keep-alive"
            if allow_gzip and "accept-encoding" not in lower_keys:
                req_headers["Accept-Encoding"] = "gzip"

            key = (scheme, host, port)
            resp = self._send_once_with_retry(
                key=key,
                method=current_method,
                target=target,
                headers=req_headers,
                body=current_body,
                timeout=timeout,
            )

            # Follow standard 301/302/303/307/308 redirects (matching urllib.request behavior)
            if resp.status in (301, 302, 303, 307, 308) and redirects_left > 0:
                loc = resp.headers.get("Location")
                if loc:
                    next_url = urllib.parse.urljoin(current_url, loc)
                    next_parsed = urllib.parse.urlsplit(next_url)
                    # Never leak auth / API-key / Signet / Host headers cross-origin on redirect
                    next_scheme = (next_parsed.scheme or "").lower()
                    next_host = (next_parsed.hostname or "").lower()
                    next_port = next_parsed.port or (443 if next_scheme == "https" else 80)
                    if next_scheme != scheme or next_host != host.lower() or next_port != port:
                        headers = {
                            k: v
                            for k, v in (headers or {}).items()
                            if k.lower() not in _CROSS_ORIGIN_STRIP_HEADERS
                        }
                    if resp.status == 303 or (resp.status in (301, 302) and current_method == "POST"):
                        current_method = "GET"
                        current_body = None
                        if headers:
                            headers = {
                                k: v
                                for k, v in headers.items()
                                if k.lower() not in _REDIRECT_BODY_HEADERS
                            }
                    current_url = next_url
                    redirects_left -= 1
                    continue

            raw_body = resp.body
            if raw_body and "gzip" in (resp.headers.get("Content-Encoding") or "").lower():
                try:
                    raw_body = gzip.decompress(raw_body)
                    resp = PooledHTTPResponse(resp.status, resp.reason, resp.headers, raw_body)
                except OSError:
                    pass

            if raise_for_status and resp.status >= 400:
                import io

                raise urllib.error.HTTPError(
                    current_url,
                    resp.status,
                    resp.reason,
                    resp.headers,
                    io.BytesIO(resp.body),
                )
            return resp

    def _send_once_with_retry(
        self,
        *,
        key: tuple[str, str, int],
        method: str,
        target: str,
        headers: dict[str, str],
        body: bytes | None,
        timeout: float,
    ) -> PooledHTTPResponse:
        is_non_idempotent = method.upper() in ("POST", "PATCH", "DELETE")
        for attempt in range(2):
            conn, reused = self._acquire(key, timeout)
            response_started = False
            try:
                if conn.sock is None:
                    conn.connect()
                    self._configure_socket(conn, timeout)
                conn.request(method, target, body=body, headers=headers)
                http_resp = conn.getresponse()
                response_started = True
                data = http_resp.read()
                status = http_resp.status
                reason = http_resp.reason
                resp_headers = http_resp.headers
                will_close = http_resp.will_close
                if will_close:
                    self._close_quietly(conn)
                else:
                    self._release(key, conn)
                return PooledHTTPResponse(status=status, reason=reason, headers=resp_headers, body=data)
            except TimeoutError:
                self._close_quietly(conn)
                raise
            except (BrokenPipeError, http.client.RemoteDisconnected):
                self._close_quietly(conn)
                # Stale keep-alive socket closed before response began -> safe single retry
                if reused and attempt == 0 and not response_started:
                    continue
                raise
            except (
                http.client.HTTPException,
                ConnectionResetError,
                ConnectionAbortedError,
                OSError,
            ):
                self._close_quietly(conn)
                # Never retry non-idempotent methods (POST/PATCH/DELETE) on arbitrary post-write
                # HTTPException / ConnectionResetError / OSError where the server may have executed.
                if reused and attempt == 0 and not is_non_idempotent:
                    continue
                raise
        raise RuntimeError("HTTP connection pool exhausted retry attempts")

    def close_all(self) -> None:
        with self._lock:
            pools = list(self._pools.values())
            self._pools.clear()
        for q in pools:
            while q:
                self._close_quietly(q.popleft().conn)


_DEFAULT_POOL = HTTPConnectionPool()


def default_http_pool() -> HTTPConnectionPool:
    return _DEFAULT_POOL
