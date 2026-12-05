"""Shared dollar budget for every LLM call (agent runtime path, compiler, experiment scripts).

The ledger lives in Redis so the service container and scripts run on the host draw from
one balance. Before a call, check() raises LLMBudgetExhausted when the ledger has reached
LLM_BUDGET_USD; after a call, charge() adds the call's cost at the model's price. With no
LLM_BUDGET_USD set the guard is off. If Redis cannot be reached while a budget is set, the
call is refused (fail closed: money cannot be tracked).

Inspect / reset from the host:
  redis-cli -h localhost GET llm:budget:spent_usd
  redis-cli -h localhost SET llm:budget:spent_usd 0
"""
from __future__ import annotations

import os

import structlog

log = structlog.get_logger()

KEY = "llm:budget:spent_usd"
# USD per 1M tokens (input, output). Unknown models are charged at the highest listed price.
PRICES = {"gpt-oss-120b": (0.35, 0.75), "qwen-3.8-27b": (0.99, 1.49)}
_FALLBACK = (0.99, 1.49)
_client = None


class LLMBudgetExhausted(RuntimeError):
    pass


def _cap() -> float | None:
    raw = os.environ.get("LLM_BUDGET_USD", "").strip()
    return float(raw) if raw else None


def _redis():
    global _client
    if _client is None:
        import redis.asyncio as aioredis
        url = os.environ.get("LLM_BUDGET_REDIS_URL") or os.environ.get("REDIS_URL") or "redis://localhost:6379/0"
        _client = aioredis.from_url(url, socket_timeout=3)
    return _client


def cost(model: str, usage: dict) -> float:
    pin, pout = PRICES.get(model, _FALLBACK)
    return (int(usage.get("prompt_tokens") or 0) * pin + int(usage.get("completion_tokens") or 0) * pout) / 1e6


async def spent() -> float:
    raw = await _redis().get(KEY)
    return float(raw or 0.0)


async def check() -> None:
    cap = _cap()
    if cap is None:
        return
    try:
        s = await spent()
    except Exception as exc:
        raise LLMBudgetExhausted(f"LLM budget ledger unavailable ({exc}); call refused") from exc
    if s >= cap:
        log.warning("llm_budget_exhausted", spent_usd=round(s, 4), cap_usd=cap)
        raise LLMBudgetExhausted(f"LLM budget exhausted: ${s:.3f} of ${cap:.2f}")


async def charge(model: str, usage: dict) -> None:
    if _cap() is None or not usage:
        return
    c = cost(model, usage)
    try:
        total = await _redis().incrbyfloat(KEY, c)
        log.info("llm_budget_charge", model=model, usd=round(c, 5), spent_usd=round(float(total), 4))
    except Exception as exc:
        log.error("llm_budget_charge_failed", error=str(exc)[:120], usd=round(c, 5))
