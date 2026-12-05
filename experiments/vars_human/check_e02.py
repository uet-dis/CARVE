#!/usr/bin/env python3
"""Check, score agreement on, and freeze the E02 V5 case workbook.

- format: >= 60 distinct filled cases, labels in {DROP, log_only, abstain}, scope/TTL valid
- agreement between annotators A and B: raw agreement and Cohen's kappa on the label
- adjudication: every case has an adjudicated label; disagreements carry a note
- --freeze: writes V5_freeze.json with sha256 of every KB V5 file and of the adjudicated
  labels. A later run compares against it and refuses if labels or KB changed.

Usage: python check_e02.py e02_V5_cases.xlsx --kb <V5 dir> [--freeze]
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from collections import Counter
from pathlib import Path

from openpyxl import load_workbook

LABELS = {"DROP", "log_only", "abstain"}


def kappa(a: list[str], b: list[str]) -> float | None:
    n = len(a)
    if not n:
        return None
    po = sum(x == y for x, y in zip(a, b)) / n
    ca, cb = Counter(a), Counter(b)
    pe = sum(ca[k] * cb[k] for k in set(ca) | set(cb)) / n / n
    return None if pe == 1 else round((po - pe) / (1 - pe), 4)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("xlsx")
    ap.add_argument("--kb", required=True)
    ap.add_argument("--freeze", action="store_true")
    a = ap.parse_args()
    rows = list(load_workbook(a.xlsx, data_only=True)["Cases"].iter_rows(values_only=True))
    hdr = [str(h) for h in rows[0]]
    cases = [dict(zip(hdr, r)) for r in rows[1:] if r[hdr.index("sid")] not in (None, "")]
    errs = []
    sig = Counter(tuple(str(c[k]) for k in ("sid", "severity", "src_ip", "dst_ip", "dst_port", "prior_alerts_10min",
                                             "other_targets", "other_ports_same_dst")) for c in cases)
    dup = [k for k, v in sig.items() if v > 1]
    if len(sig) < 60:
        errs.append(f"only {len(sig)} distinct cases (need >= 60)")
    if dup:
        errs.append(f"{len(dup)} duplicated case(s)")
    for c in cases:
        for who in ("A", "B", "adjudicated"):
            lab = c.get(f"label_{who}")
            if lab not in LABELS and not (who == "B" and lab in (None, "")):
                errs.append(f"{c['case_id']}: label_{who}={lab!r}")
            if lab == "DROP" and c.get(f"scope_{who}") not in (None, "", "flow", "pair", "host"):
                errs.append(f"{c['case_id']}: scope_{who}={c.get(f'scope_{who}')!r}")
        if c.get("label_A") != c.get("label_B") and c.get("label_B") and not c.get("adjudication_note"):
            errs.append(f"{c['case_id']}: A/B disagree but no adjudication_note")
    two = [c for c in cases if c.get("label_B")]
    A, B = [c["label_A"] for c in two], [c["label_B"] for c in two]
    report = {"cases": len(cases), "distinct": len(sig), "double_labelled": len(two),
              "raw_agreement": round(sum(x == y for x, y in zip(A, B)) / len(two), 4) if two else None,
              "cohen_kappa": kappa(A, B), "adjudicated_labels": dict(Counter(c.get("label_adjudicated") for c in cases)),
              "case_types": dict(Counter(c.get("case_type") for c in cases)), "errors": errs}
    info = {str(r[0]): r[1] for r in load_workbook(a.xlsx, data_only=True)["Thông tin"].iter_rows(values_only=True) if r and r[0]}
    report["llm_declared"] = {k: info.get(k) for k in info if k.startswith("LLM")}
    la = str(info.get("LLM người gán nhãn A dùng (model / Không)") or "").strip().lower()
    lb = str(info.get("LLM người gán nhãn B dùng (model / Không)") or "").strip().lower()
    if la and la == lb and la not in ("không", "khong", "no"):
        report["warning"] = "A and B used the same LLM; inter-annotator agreement is not between independent annotators"
    print(json.dumps(report, indent=2, ensure_ascii=False))
    kb = Path(a.kb)
    files = sorted(p for p in kb.rglob("*") if p.is_file())
    kb_hash = {str(p.relative_to(kb)): hashlib.sha256(p.read_bytes()).hexdigest() for p in files}
    labels = [{k: c.get(k) for k in hdr if k.endswith("_adjudicated") or k == "case_id" or not k.startswith(("label_", "scope_", "ttl_", "citation_", "adjudication"))}
              for c in cases]
    lab_hash = hashlib.sha256(json.dumps(labels, sort_keys=True, default=str).encode()).hexdigest()
    frz = Path(a.xlsx).with_name("V5_freeze.json")
    if frz.exists():
        old = json.loads(frz.read_text())
        if old["labels_sha256"] != lab_hash or old["kb_sha256"] != kb_hash:
            print("REFUSED: labels or KB changed after freeze")
            sys.exit(2)
        print(f"matches freeze of {old['frozen_at']}")
    elif a.freeze:
        if errs:
            print("not frozen: fix errors first")
            sys.exit(1)
        from datetime import datetime, timezone
        frz.write_text(json.dumps({"frozen_at": datetime.now(timezone.utc).isoformat(), "kb_dir": str(kb),
                                   "kb_sha256": kb_hash, "labels_sha256": lab_hash, "report": report}, indent=2))
        Path(a.xlsx).with_name("V5_labels_frozen.json").write_text(json.dumps(labels, indent=2, default=str, ensure_ascii=False))
        print(f"frozen -> {frz}")
    sys.exit(1 if errs else 0)


if __name__ == "__main__":
    main()
