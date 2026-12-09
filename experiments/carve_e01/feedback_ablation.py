#!/usr/bin/env python3
"""E01 ablation: typed counterexample feedback vs generic verification-failure feedback.

Paired design over the saved pool (results/synth_pool_20261103): every round-0 draft that
failed verification and whose program was stored is repaired twice from the same context,
once per arm, for R repeats:
  typed   : the verifier's counterexamples (exactly what the deployed loop sends)
  generic : "The verifier rejected the program." with no counterexample and no check name
Both arms use the deployed compiler's model, system prompt, KB message, temperature and
reasoning effort recorded in the pool, and the same repair budget (MAX_REPAIR_ROUNDS = 3)
and timeout. Parse failures during repair get the parse message in the typed arm and the
generic message in the generic arm. The round-0 assistant turn is reconstructed as the
stored program JSON (the raw model text was not stored) in BOTH arms, so the arms differ
only in the feedback. Self-review is not part of this ablation (it runs only after a
candidate verifies and is identical for both arms).

Cost guard: price per 1M tokens (input/output) and a dollar cap; the run stops before a
call that would start above the cap, and on HTTP 402. Order is interleaved
(repeat -> candidate -> arm) so a stop leaves complete pairs.

Usage (from intelligence-layer/):
  .venv/bin/python ../experiments/carve_e01/feedback_ablation.py --out ../experiments/results/carve_e01/feedback_ablation_<ts> \
      --repeats 3 --cap 3.0 [--dry-run]
"""
from __future__ import annotations

import argparse
import asyncio
import glob
import json
import sys
import time
from pathlib import Path

IL = Path(__file__).resolve().parents[2] / "intelligence-layer"
sys.path.insert(0, str(IL))
sys.path.insert(0, str(IL.parent / "experiments" / "compiled_policy"))
from src.compiler import compiler as C  # noqa: E402
from src.compiler.dsl import Program, ProgramError  # noqa: E402
from src.compiler.kb import KBSnapshot  # noqa: E402
from src.compiler.verifier import verify  # noqa: E402
from src.config import Settings  # noqa: E402

POOL = IL.parent / "experiments" / "results" / "synth_pool_20261103"
KBS = {"V0": IL / "knowledge_v2", "V4": IL.parent / "experiments" / "compiled_policy" / "kb_variants" / "v4_all"}
GENERIC = "The verifier rejected the program."
TAIL = "\n\nReturn the complete corrected program (all rules), JSON only."


class Budget:
    def __init__(self, cap, pin, pout):
        self.cap, self.pin, self.pout = cap, pin, pout
        self.prompt = self.completion = self.calls = 0
        self.stopped = ""

    @property
    def dollars(self):
        return self.prompt / 1e6 * self.pin + self.completion / 1e6 * self.pout

    def add(self, usage):
        self.prompt += int(usage.get("prompt_tokens") or 0)
        self.completion += int(usage.get("completion_tokens") or 0)
        self.calls += 1


def candidates():
    out = []
    for kb in ("V0", "V4"):
        for f in sorted(glob.glob(str(POOL / kb / "run_*.json"))):
            a = json.loads(Path(f).read_text())
            r0 = [r for r in a["rounds"] if r["stage"] == "draft"][0]
            if not r0.get("ok") and "candidate" in r0:
                out.append({"kb": kb, "run": a["run"], "candidate": r0["candidate"], "temperature": a["temperature"],
                            "reasoning_effort": a["reasoning_effort"], "model": a["model"],
                            "pool_rounds_typed": len([r for r in a["rounds"] if r["stage"] == "draft"]) - 1})
    return out


async def repair(comp, kb, cand, arm, budget, lock):
    """Repair one candidate under one arm; returns the trajectory record."""
    base = [{"role": "system", "content": C.SYSTEM + "\n" + C.LANGUAGE},
            {"role": "user", "content": C._kb_message(kb) + "\n\nWrite the response program for this fabric."}]
    prog = Program.from_json(cand["candidate"], kb.zone_names())
    rep = verify(kb, prog)
    feedback = rep.counterexamples()
    messages = base + [{"role": "assistant", "content": json.dumps(cand["candidate"])}]
    rec = {"kb": cand["kb"], "run": cand["run"], "arm": arm, "rounds": [], "verified": False,
           "prompt_tokens": 0, "completion_tokens": 0, "seconds": 0.0}
    t0 = time.monotonic()
    for rnd in range(1, C.MAX_REPAIR_ROUNDS + 1):
        msg = ("The verifier rejected the program. Counterexamples:\n- " + "\n- ".join(feedback)) if arm == "typed" \
            else GENERIC
        messages = messages + [{"role": "user", "content": msg + TAIL}]
        async with lock:
            if budget.stopped or budget.dollars >= budget.cap:
                budget.stopped = budget.stopped or f"cap {budget.cap} reached at ${budget.dollars:.3f}"
                rec["aborted"] = budget.stopped
                break
        try:
            content, usage, latency = await comp._call(messages)
        except Exception as exc:
            if "402" in str(exc):
                budget.stopped = "HTTP 402 (credit exhausted)"
            rec["aborted"] = f"call failed: {str(exc)[:160]}"
            break
        async with lock:
            budget.add(usage)
        rec["prompt_tokens"] += int(usage.get("prompt_tokens") or 0)
        rec["completion_tokens"] += int(usage.get("completion_tokens") or 0)
        entry = {"round": rnd, "latency_s": round(latency, 2), "prompt_tokens": usage.get("prompt_tokens"),
                 "completion_tokens": usage.get("completion_tokens")}
        try:
            prog = Program.from_json(C._extract_json(content), kb.zone_names())
        except ProgramError as exc:
            entry["parse_error"] = str(exc)[:200]
            rec["rounds"].append(entry)
            feedback = [f"The program could not be parsed: {exc}"]
            messages = messages + [{"role": "assistant", "content": content[:60000]}]
            continue
        rep = verify(kb, prog)
        entry.update(rep.summary())
        rec["rounds"].append(entry)
        if rep.ok:
            rec["verified"] = True
            rec["final"] = prog.to_json()
            break
        feedback = rep.counterexamples()
        messages = messages + [{"role": "assistant", "content": content[:60000]}]
    rec["n_calls"] = len(rec["rounds"])
    rec["seconds"] = round(time.monotonic() - t0, 1)
    return rec


async def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    ap.add_argument("--repeats", type=int, default=3)
    ap.add_argument("--cap", type=float, default=3.0)
    ap.add_argument("--price-in", type=float, default=0.35)
    ap.add_argument("--price-out", type=float, default=0.75)
    ap.add_argument("--parallel", type=int, default=3)
    ap.add_argument("--dry-run", action="store_true")
    a = ap.parse_args()
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    cands = candidates()
    kbs = {k: KBSnapshot.load(p) for k, p in KBS.items()}
    jobs = [(r, c, arm) for r in range(a.repeats) for c in cands for arm in ("typed", "generic")]
    print(f"{len(cands)} candidates x {a.repeats} repeats x 2 arms = {len(jobs)} trajectories; cap ${a.cap}")
    if a.dry_run:
        return
    c0 = cands[0]
    comp = C.Compiler.from_settings(Settings(_env_file=str(IL / ".env")), temperature=c0["temperature"],
                                    reasoning_effort=c0["reasoning_effort"])
    assert comp.model == c0["model"], (comp.model, c0["model"])
    budget, lock, sem = Budget(a.cap, a.price_in, a.price_out), asyncio.Lock(), asyncio.Semaphore(a.parallel)
    log = open(out / "trajectories.jsonl", "a")

    async def job(r, c, arm):
        async with sem:
            if budget.stopped:
                return
            rec = await repair(comp, kbs[c["kb"]], c, arm, budget, lock)
            rec["repeat"] = r
            log.write(json.dumps(rec) + "\n")
            log.flush()
            print(f"r{r} {c['kb']}#{c['run']:02d} {arm:7} verified={rec['verified']} calls={rec['n_calls']} "
                  f"${budget.dollars:.3f} {rec.get('aborted', '')}", flush=True)

    await asyncio.gather(*(job(*j) for j in jobs))
    summary = {"model": comp.model, "temperature": comp.temperature, "reasoning_effort": comp.reasoning_effort,
               "max_rounds": C.MAX_REPAIR_ROUNDS, "price_per_M": [a.price_in, a.price_out],
               "calls": budget.calls, "prompt_tokens": budget.prompt, "completion_tokens": budget.completion,
               "estimated_dollars": round(budget.dollars, 4), "stopped": budget.stopped}
    (out / "run_meta.json").write_text(json.dumps(summary, indent=2))
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    asyncio.run(main())
