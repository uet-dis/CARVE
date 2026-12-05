# VARS: Counterexample-Guided LLM Response Synthesis for Safe East-West Containment

VARS compiles a Zero Trust knowledge base into a response program ahead of time. An LLM
writes candidate programs. An exhaustive verifier checks every candidate on all 136,080 points
of the finite alert domain D(K), and typed counterexamples drive repair. Verified candidates are
merged by strict majority, and the ensemble is bound to the knowledge-base digest. Alerts the
program does not decide go to a guarded runtime agent. Both paths share one deterministic
validation and enforcement boundary.

## Layout

| Path | Contents |
|---|---|
| `intelligence-layer/src/compiler/` | response language (`dsl.py`), knowledge-base snapshot and digest (`kb.py`), exhaustive verifier (`verifier.py`), LLM synthesis loop (`compiler.py`), runtime fast path (`fast_path.py`) |
| `intelligence-layer/src/agent/` | runtime agent pipeline (`graph.py`, `nodes.py`), shared validators, rate limiter, circuit breaker, response cache |
| `intelligence-layer/knowledge_v2/` | knowledge base K of the eight-zone fabric |
| `intelligence-layer/compiled/` | deployed artefacts: gpt-oss-120b and Qwen ensembles |
| `experiments/compiled_policy/` | synthesis pool, grader (`evaluate.py`), KB variants V1–V4, latency and scale runs, S11 campaign |
| `experiments/scenarios/`, `harness/`, `paper_scenarios/` | live testbed scenarios S1–S10 |
| `experiments/vars_e01/` | E01: consensus adapter for the normalized deterministic baseline; `reference/vars_offline_checks.py` is the standalone specification check (reference only, not production code) |
| `experiments/vars_e03/PROTOCOL.md` | E03: data-plane blocking, collateral, TTL recovery and decoy protocol |
| `experiments/vars_e04/boundary_tests.py` | E04: boundary and contract tests against the production code |
| `experiments/vars_e04/offline_fixture_equivalence.py` | E04: the reference checker's fixtures replayed on the production parser, verifier and ensemble |
| `experiments/vars_human/` | E01/E02 workbooks for the human normalizer and V5 annotators (KB facts pre-filled, decisions blank), converter and freeze/agreement checker |

Experiment results are not included in this repository.

## Running the offline checks

```bash
cd intelligence-layer
uv sync                                   # Python >= 3.12
.venv/bin/python -m pytest tests/unit -q
.venv/bin/python ../experiments/vars_e04/boundary_tests.py --out /tmp/vars_e04
.venv/bin/python ../experiments/compiled_policy/evaluate.py knowledge_v2 compiled/policy.json
python ../experiments/vars_e01/reference/vars_offline_checks.py
```

None of these commands call a model. Synthesis (`experiments/compiled_policy/synth_pool.py`,
`compile_kb.py`) needs an OpenAI-compatible endpoint configured in `intelligence-layer/.env`;
copy `.env.example` and fill in the keys and passwords.

Known stale tests: four tests in `tests/unit/test_safety.py` predate knowledge base V2 and fail.
