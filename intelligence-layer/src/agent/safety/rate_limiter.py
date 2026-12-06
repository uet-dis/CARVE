"""L5: Blast radius limits — per-minute (with unverified-source share), per-IP, and total caps.

With a Redis client the limiter state lives in Redis and every check-and-reserve runs as one
Lua script on the server clock, so all agent processes share one budget. Without Redis (unit
tests) the same semantics run in memory for one process.

A reservation is returned as a token; the caller releases it with `refund(token)` when the
rule is not committed (enforcement error or partial ACK), so failed writes do not consume
the budget.
"""
from __future__ import annotations

import asyncio
import time
import uuid
from collections import defaultdict, deque

PREFIX = "agent:rl:"

# KEYS: 1 minute zset, 2 unverified zset, 3 per-ip zset, 4 total counter
# ARGV: member, max_min, max_unv, max_total, max_ip, ip_window_ms, verified(0/1), active(-1=none)
_RESERVE = """
local t = redis.call('TIME')
local now = tonumber(t[1]) * 1000 + math.floor(tonumber(t[2]) / 1000)
local m = ARGV[1]
local max_min, max_unv, max_total, max_ip = tonumber(ARGV[2]), tonumber(ARGV[3]), tonumber(ARGV[4]), tonumber(ARGV[5])
local ipw, verified, active = tonumber(ARGV[6]), tonumber(ARGV[7]), tonumber(ARGV[8])
redis.call('ZREMRANGEBYSCORE', KEYS[1], '-inf', now - 60000)
redis.call('ZREMRANGEBYSCORE', KEYS[2], '-inf', now - 60000)
redis.call('ZREMRANGEBYSCORE', KEYS[3], '-inf', now - ipw)
local n = redis.call('ZCARD', KEYS[1])
if n >= max_min then return {1, n} end
if verified == 0 then
  local u = redis.call('ZCARD', KEYS[2])
  if u >= max_unv then return {2, u} end
end
local cur = active
if cur < 0 then cur = tonumber(redis.call('GET', KEYS[4]) or '0') end
if cur >= max_total then return {3, cur} end
local ip = redis.call('ZCARD', KEYS[3])
if ip >= max_ip then return {4, ip} end
redis.call('ZADD', KEYS[1], now, m); redis.call('PEXPIRE', KEYS[1], 120000)
if verified == 0 then redis.call('ZADD', KEYS[2], now, m); redis.call('PEXPIRE', KEYS[2], 120000) end
redis.call('ZADD', KEYS[3], now, m); redis.call('PEXPIRE', KEYS[3], ipw + 60000)
redis.call('INCR', KEYS[4])
return {0, 0}
"""

# KEYS: 1 minute, 2 unverified, 3 per-ip, 4 total; ARGV: member
_REFUND = """
local removed = redis.call('ZREM', KEYS[1], ARGV[1])
redis.call('ZREM', KEYS[2], ARGV[1])
redis.call('ZREM', KEYS[3], ARGV[1])
if removed == 1 and tonumber(redis.call('GET', KEYS[4]) or '0') > 0 then redis.call('DECR', KEYS[4]) end
return removed
"""


class RateLimiter:
    def __init__(
        self,
        max_per_minute: int = 5,
        max_total: int = 50,
        max_per_ip: int = 3,
        per_ip_window: int = 300,  # seconds
        max_unverified_per_minute: int = 3,
        redis=None,
    ) -> None:
        self._max_per_minute = max_per_minute
        self._max_total = max_total
        self._max_per_ip = max_per_ip
        self._per_ip_window = per_ip_window
        # Alerts whose source address is not proven by a bidirectional exchange (spoofable) may
        # use at most this many of the per-minute slots; the rest stay reserved for verified
        # sources, so forged alerts cannot starve containment of a proven attacker.
        self._max_unverified = min(max_unverified_per_minute, max_per_minute)
        self._redis = redis  # redis.asyncio client (decode_responses=True) or None
        self._last_token: str | None = None

        self._lock = asyncio.Lock()
        self._minute_window: deque[tuple[float, str]] = deque()
        self._unverified_window: deque[tuple[float, str]] = deque()
        self._total_count: int = 0
        self._per_ip: dict[str, deque[tuple[float, str]]] = defaultdict(deque)
        self._token_ip: dict[str, str] = {}

    # ── messages ──────────────────────────────────────────────────────────────
    def _msg(self, code: int, n: int, bare_ip: str) -> str:
        if code == 1:
            return f"L5: Rate limit exceeded — {n} rules pushed in last 60s (max={self._max_per_minute})"
        if code == 2:
            return (f"L5: Unverified-source budget exhausted — {n} rules for unverified sources in last "
                    f"60s (max={self._max_unverified}); {self._max_per_minute - self._max_unverified} "
                    f"slot(s) reserved for verified sources")
        if code == 3:
            return f"L5: Active agent rule cap reached — {n} (max={self._max_total}). Manual review required."
        return (f"L5: Per-IP rate limit for {bare_ip} — {n} rules in {self._per_ip_window}s "
                f"(max={self._max_per_ip})")

    def _keys(self, bare_ip: str) -> list[str]:
        return [PREFIX + "min", PREFIX + "unv", PREFIX + "ip:" + bare_ip, PREFIX + "total"]

    # ── reserve / refund ─────────────────────────────────────────────────────
    async def reserve(self, src_ip: str, active_rules: int | None = None,
                      source_verified: bool = False) -> tuple[str | None, str | None]:
        """Atomically check every L5 limit and reserve one slot.
        Returns (error, None) when a limit is exceeded, else (None, token)."""
        bare_ip = src_ip.split("/")[0]
        token = f"{bare_ip}|{uuid.uuid4().hex}"
        if self._redis is not None:
            code, n = await self._redis.eval(
                _RESERVE, 4, *self._keys(bare_ip), token, self._max_per_minute, self._max_unverified,
                self._max_total, self._max_per_ip, self._per_ip_window * 1000,
                1 if source_verified else 0, -1 if active_rules is None else int(active_rules))
            code, n = int(code), int(n)
            return (self._msg(code, n, bare_ip), None) if code else (None, token)

        async with self._lock:
            now = time.monotonic()
            for dq in (self._minute_window, self._unverified_window):
                while dq and dq[0][0] < now - 60:
                    dq.popleft()
            ipq = self._per_ip[bare_ip]
            while ipq and ipq[0][0] < now - self._per_ip_window:
                ipq.popleft()
            if len(self._minute_window) >= self._max_per_minute:
                return self._msg(1, len(self._minute_window), bare_ip), None
            if not source_verified and len(self._unverified_window) >= self._max_unverified:
                return self._msg(2, len(self._unverified_window), bare_ip), None
            current = self._total_count if active_rules is None else active_rules
            if current >= self._max_total:
                return self._msg(3, current, bare_ip), None
            if len(ipq) >= self._max_per_ip:
                return self._msg(4, len(ipq), bare_ip), None
            self._minute_window.append((now, token))
            if not source_verified:
                self._unverified_window.append((now, token))
            self._total_count += 1
            ipq.append((now, token))
            self._token_ip[token] = bare_ip
            return None, token

    async def refund(self, token: str | None) -> bool:
        """Release a reservation whose rule was not committed. Idempotent."""
        if not token:
            return False
        bare_ip = token.split("|", 1)[0]
        if self._redis is not None:
            return bool(int(await self._redis.eval(_REFUND, 4, *self._keys(bare_ip), token)))
        async with self._lock:
            hit = False
            for dq in (self._minute_window, self._unverified_window, self._per_ip.get(bare_ip, deque())):
                for item in list(dq):
                    if item[1] == token:
                        dq.remove(item)
                        hit = True
            if hit and self._token_ip.pop(token, None) is not None and self._total_count > 0:
                self._total_count -= 1
            return hit

    async def check_and_consume(self, src_ip: str, active_rules: int | None = None,
                                source_verified: bool = False) -> str | None:
        """Backward-compatible form of `reserve`; the token is kept as `last_token`."""
        err, token = await self.reserve(src_ip, active_rules=active_rules, source_verified=source_verified)
        self._last_token = token
        return err

    @property
    def last_token(self) -> str | None:
        return self._last_token

    # ── maintenance ──────────────────────────────────────────────────────────
    async def reset(self) -> None:
        """Clear all limiter state (eval/test resets between runs)."""
        if self._redis is not None:
            keys = [k async for k in self._redis.scan_iter(match=PREFIX + "*")]
            if keys:
                await self._redis.delete(*keys)
        async with self._lock:
            self._minute_window.clear()
            self._unverified_window.clear()
            self._total_count = 0
            self._per_ip.clear()
            self._token_ip.clear()

    async def get_stats(self) -> dict:
        if self._redis is not None:
            t = await self._redis.time()
            now = int(t[0]) * 1000 + int(t[1]) // 1000
            return {"last_minute": int(await self._redis.zcount(PREFIX + "min", now - 60000, "+inf")),
                    "last_minute_unverified": int(await self._redis.zcount(PREFIX + "unv", now - 60000, "+inf")),
                    "total": int(await self._redis.get(PREFIX + "total") or 0),
                    "shared": True}
        async with self._lock:
            return {"last_minute": len(self._minute_window),
                    "last_minute_unverified": len(self._unverified_window),
                    "total": self._total_count, "shared": False}
