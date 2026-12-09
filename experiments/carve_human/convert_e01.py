#!/usr/bin/env python3
"""Filled E01 workbook -> reference-schema JSON (input of carve_offline_checks.py).

Purely mechanical: cells are split on commas and typed; nothing is inferred. Rows marked
skip, and rows with no action, are reported and left out. For V1-V4, pass --base with the
V0 JSON to count the fields edited relative to it (the update effort of the todo).

Usage (from intelligence-layer/, openpyxl importable):
  .venv/bin/python ../experiments/carve_human/convert_e01.py e01_V0.xlsx [--base V0.json] [--run]
--run also executes the E01 adapter (verifier + grader) on the result.
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

from openpyxl import load_workbook

COND = ["signature", "severity", "source_zone", "destination_zone", "policy_verdict", "protected",
        "prior_alerts", "other_targets", "other_ports"]
KB_DIR = {"V0": "knowledge_v2", "V1": "../experiments/compiled_policy/kb_variants/v1_new_sigs",
          "V2": "../experiments/compiled_policy/kb_variants/v2_new_zone",
          "V3": "../experiments/compiled_policy/kb_variants/v3_retune",
          "V4": "../experiments/compiled_policy/kb_variants/v4_all"}


def lit(field: str, s: str):
    s = s.strip()
    if field == "signature":
        return "unknown" if s.lower() == "unknown" else int(s.replace("SID", "").strip())
    if field == "protected":
        if s.lower() not in ("true", "false"):
            raise ValueError(f"protected must be true/false, got {s!r}")
        return s.lower() == "true"
    if field in ("prior_alerts", "other_targets", "other_ports"):
        return int(s)
    if field == "severity":
        return s.upper() if s.upper().startswith("P") else f"P{int(s)}"
    return s.upper() if field == "policy_verdict" else s


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("xlsx")
    ap.add_argument("--base")
    ap.add_argument("--run", action="store_true")
    a = ap.parse_args()
    wb = load_workbook(a.xlsx, data_only=True)
    info = {str(r[0]): r[1] for r in wb["Thông tin"].iter_rows(values_only=True) if r and r[0]}
    ws = wb["Entries"]
    rows = list(ws.iter_rows(values_only=True))
    hdr = [str(h) for h in rows[0]]
    col = {h: i for i, h in enumerate(hdr)}
    entries, problems, skipped = [], [], []
    for r in rows[1:]:
        if not any(r):
            continue
        rid = r[col["row"]]
        g = lambda h: "" if r[col[h]] is None else str(r[col[h]]).strip()
        if g("skip").lower() == "x" or not g("action"):
            skipped.append(rid)
            continue
        try:
            when = {}
            for c in COND:
                v = g(f"when_{c}")
                if v:
                    when[c] = [lit(c, x) for x in v.split(",") if x.strip()]
            act = g("action").lower()
            out = {"action": act}
            if act == "drop":
                ttl = float(g("ttl"))
                out.update(scope=g("scope").lower(), ttl=int(ttl) if ttl == int(ttl) else ttl,
                           confidence=float(g("confidence")),
                           citations=[x.strip() for x in g("citations").replace(";", ",").split(",") if x.strip()])
            entries.append({"when": when, "outcome": out, "_row": rid})
        except Exception as exc:
            problems.append(f"row {rid}: {exc}")
    kb = str(info.get("KB") or "")
    doc = {"kb": kb, "normalizer": info.get("Người chuẩn hoá (vai trò, không cần tên)"),
           "normalization_minutes": info.get("Tổng số phút"),
           "author_involved": info.get("Có tham gia viết CARVE? (phải là Không)", info.get("Có tham gia viết VARS? (phải là Không)")),
           "defaults": info.get("Mặc định đã dùng") or "", "source_xlsx": Path(a.xlsx).name,
           "llm_assisted": info.get("Có dùng LLM? (Có/Không)"),
           "llm_model_and_steps": info.get("Model LLM và dùng cho bước nào"),
           "rows_edited_after_llm": info.get("Số dòng đã sửa sau khi LLM đề xuất"),
           "entries": [{k: v for k, v in e.items() if k != "_row"} for e in entries]}
    if a.base:
        base = json.loads(Path(a.base).read_text())["entries"]
        key = lambda e: json.dumps(e, sort_keys=True)
        bset, cset = {key(e) for e in base}, {key(e) for e in doc["entries"]}
        edited = 0
        for e in doc["entries"]:
            if key(e) not in bset:
                # count changed fields against the closest base entry (same signature set)
                cands = [b for b in base if b["when"].get("signature") == e["when"].get("signature")] or [{}]
                diff = min(sum((b.get("when", {}).get(k) != e["when"].get(k)) for k in set(b.get("when", {})) | set(e["when"]))
                           + sum((b.get("outcome", {}).get(k) != e["outcome"].get(k)) for k in set(b.get("outcome", {})) | set(e["outcome"]))
                           for b in cands)
                edited += diff
        removed = len(bset - cset)
        doc["fields_edited"] = edited
        doc["entries_removed_vs_base"] = removed
    out = Path(a.xlsx).with_suffix(".json")
    out.write_text(json.dumps(doc, indent=2, ensure_ascii=False))
    print(f"{out}: {len(entries)} entries, skipped rows {skipped}, problems {len(problems)}")
    for p in problems:
        print("  ", p)
    if problems:
        sys.exit(1)
    if str(doc["llm_assisted"] or "").strip().lower() in ("", "none"):
        print("WARNING: 'Có dùng LLM?' is blank; the paper must state how the baseline was produced")
    if any(m in str(doc["llm_model_and_steps"] or "").lower() for m in ("gpt-oss", "qwen")):
        print("WARNING: the declared LLM is one of the CARVE models; the baseline is not independent of them")
    if str(doc["author_involved"] or "").strip().lower() not in ("không", "khong", "no"):
        print("WARNING: 'Có tham gia viết CARVE?' must be 'Không' for this baseline to count")
    if a.run:
        kb_dir = KB_DIR.get(kb, "knowledge_v2")
        res = Path("../experiments/results/carve_e01") / f"baseline_{kb}"
        subprocess.run([sys.executable, "../experiments/carve_e01/consensus_adapter.py", "--kb", kb_dir,
                        "--normalized", str(out), "--out", str(res)], check=False)


if __name__ == "__main__":
    main()
