# CARVE: Counterexample-Guided LLM Synthesis of Verified Response Programs for Bounded East–West Containment in Zero Trust Microsegmentation

CARVE (Compiled, Architecture-derived Responses with Verification before Enforcement) separates offline response synthesis and exhaustive static verification from online graph-grounded reasoning for deferred alerts. Both paths share deterministic validation, bounded admission, and least-privilege DROP-only enforcement. Verified programs are activated only against compatible knowledge-base snapshots.

## Main experimental results

The manuscript reports the following results for the primary deployed configuration on the eight-zone SONiC fabric. The offline verification and fidelity counts have been reproduced from the stored artifact. Repair and live-network latency results are reported from the manuscript, not newly measured.

| Metric | Result |
|---|---:|
| Exhaustively verified abstract inputs | 136,080 |
| Graded inputs | 14,970 |
| Agreement among decided graded inputs | 100% |
| Coverage of graded inputs | 100% |
| Typed vs generic repair success | 39/39 vs 19/39 |
| Repair token reduction | 56% |
| Median decision latency, CARVE vs guarded runtime-only | 0.59 s vs 3.12 s (81.1% reduction) |
| Median effective blocking latency on the evaluated permitted path | 0.34 s vs 2.56 s (86.7% reduction) |

Four KB-change experiments evaluate resynthesis; each reportedly produces a statically verified program in under four minutes. Fidelity figures above apply only to the primary deployed ensemble and are not pooled across different artifacts or snapshots. Static verification does not establish semantic correctness, source authenticity, or physical enforcement.

## Repository layout

| Path | Contents |
|---|---|
| `intelligence-layer/src/compiler/` | Response DSL, KB snapshot/digest, exhaustive verifier, synthesis, compiled path |
| `intelligence-layer/src/agent/` | Runtime reasoning, validators, rate limiter, circuit breaker, cache |
| `intelligence-layer/knowledge_v2/` | Eight-zone KB |
| `intelligence-layer/compiled/` | Stored primary and cross-model artifacts |
| `experiments/compiled_policy/` | Grader, KB variants, synthesis and throughput experiments |
| `experiments/scenarios/`, `harness/`, `paper_scenarios/` | SONiC testbed experiments |
| `experiments/carve_e01/` | Feedback ablation, deterministic baseline adapter, standalone reference checker |
| `experiments/carve_e02/` | Held-out KB and independent annotation protocol, frozen-case evaluator (no completed E02 results) |
| `experiments/carve_e03/` | Data-plane and decoy experiments |
| `experiments/carve_e04/` | Boundary, fixture-equivalence and device tests |
| `experiments/carve_human/` | Human-normalization workbooks and shared human-study protocol; not completed experimental results |

## Offline reproduction

Use Python 3.12+ and uv. From the repository root:

```bash
cd intelligence-layer
uv sync --locked
uv run --locked pytest tests/unit -q
uv run --locked python ../experiments/compiled_policy/reproduce_deployed.py knowledge_v2 compiled/policy.json
uv run --locked python ../experiments/carve_e01/reference/carve_offline_checks.py
```

The reproduced offline result is recorded in [`results/deployed.json`](results/deployed.json). The deployed-artifact script checks the KB digest and exhaustively verifies the stored artifact before reporting exact counts and agreement/coverage. No model API or live switches are required. The full grader is `experiments/compiled_policy/evaluate.py`.

To evaluate a historical KB-change artifact, use its exact original KB and artifact file. The combined-change KB is available under `experiments/compiled_policy/kb_variants/v4_all/`; its deployed artifact is not included. Do not substitute a newly synthesized program or an artifact from another snapshot. Raw live-experiment results are not included in the current repository. Legacy campaign identifiers and workbook field names are retained where required to reproduce historical data; they do not denote a separate system.

Synthesis requires an OpenAI-compatible endpoint configured using `intelligence-layer/.env.example`. Never commit credentials. Live device tests require the authorized isolated testbed and are not part of the offline CI workflow.
