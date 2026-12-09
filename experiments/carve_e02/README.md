# E02 — Held-out knowledge base and independent adjudication

**Status: protocol and tooling, not completed experimental results.** The manuscript's primary deployed-artifact result and controlled KB-change/resynthesis experiments are distinct from E02. E02 tests transfer to independently authored response semantics; the current manuscript identifies independent-KB evaluation as future work. V5 denotes a held-out KB, not a replacement deployed artifact.

## Protocol

1. An author who did not tune CARVE prepares a held-out KB from the eight-zone fabric. Cover new policies/signatures, paraphrases, exceptions, correlation requirements, conflicts, and missing evidence. Record the changes.
2. Prepare at least 60 distinct alerts using the provided workbook; include all three reference actions, permitted and denied paths, protected sources and unknown signatures. Review the coverage requirements in [the human-study protocol](../carve_human/YEU_CAU_E01_E02.md), Section 3 (including at least five cases per change type).
3. Annotators A and B independently label cases from the KB without seeing CARVE outputs. Record roles, any LLM assistance and limitations, reconcile disagreements, and preserve citations. Human review of independence and coverage remains necessary.
4. Freeze the KB and adjudicated case set before synthesis. Keep the freeze file outside the synthesis prompt and record its hash. Do not edit labels after seeing predictions.
5. Synthesize a new artifact from only the frozen KB, then evaluate it offline against the frozen labels.

## Execution

From the repository root, using Python 3.12+ and uv:

```bash
cd intelligence-layer
uv sync --locked
# Use a completed copy of the workbook, not the empty template.
uv run --locked --with openpyxl==3.1.5 python ../experiments/carve_e02/check_e02.py /path/to/completed.xlsx --kb /path/to/kb_v5 --freeze --out /path/to/V5_freeze.json
# Requires the configured model endpoint; do not expose the freeze to the model.
uv run --locked python ../experiments/compiled_policy/compile_kb.py /path/to/kb_v5 /path/to/V5_artifact.json --samples 5 --rounds 3 --temperature 0.7 --effort medium
uv run --locked python ../experiments/carve_e02/evaluate_e02.py --kb /path/to/kb_v5 --freeze /path/to/V5_freeze.json --artifact /path/to/V5_artifact.json --out /path/to/E02_results.json
```

The evaluator rejects a changed KB, changed labels, incompatible artifact digest or failed static verification. It maps history counts to the same buckets and uses the same effective-severity resolution as the compiled decision path. It reports three-way accuracy, agreement and coverage on reference-decisive cases, correct abstention, automatic DROP on reference-abstain cases, action confusion, and exact scope/TTL agreement where the adjudicated DROP reference specifies these parameters. These are offline response-program metrics, not end-to-end containment outcomes.

Run synthetic regression checks:
```bash
uv run --locked --with openpyxl==3.1.5 pytest ../experiments/carve_e02/test_e02.py -q
```

No independently authored V5, completed annotations, or V5 artifact are in the repository. Do not present synthetic tests or the primary deployed artifact as E02 results. Publish the completed data only after reviewing permissions, annotation independence, and coverage.
