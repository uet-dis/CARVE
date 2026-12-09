#!/usr/bin/env python3
"""Validate independent E02 labels and freeze inputs before synthesis.

The workbook is a template, not an experimental result. No labels are inferred.
"""
from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

LABELS = {"DROP", "log_only", "abstain"}
SCOPES = {"flow", "pair", "host"}
INPUTS = ("case_id", "case_type", "sid", "severity", "src_ip", "dst_ip",
          "dst_port", "prior_alerts_10min", "other_targets", "other_ports_same_dst")
ANNOTATORS = ("A", "B", "adjudicated")
FIELDS = INPUTS + tuple(f"{field}_{who}" for who in ANNOTATORS
                        for field in ("label", "scope", "ttl", "citation")) + ("adjudication_note",)
KB_FILES = ("zones.md", "policy-matrix.md", "sids.md", "invariants.md",
            "assets.md", "severity-scoring.md", "baselines.md")


def canonical_hash(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, ensure_ascii=False,
                                    separators=(",", ":"), allow_nan=False).encode("utf-8")).hexdigest()


def kb_hashes(root):
    root = Path(root)
    infra = root / "infra" if (root / "infra").is_dir() else root
    missing = [name for name in KB_FILES if not (infra / name).is_file()]
    if missing:
        raise ValueError("Incomplete KB: " + ", ".join(missing))
    return {p.relative_to(root).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in sorted(root.rglob("*")) if p.is_file()}


def integer(value, lo, hi, field):
    if type(value) is not int or not lo <= value <= hi:
        raise ValueError(f"{field} must be an integer in [{lo}, {hi}]")
    return value


def normalize_case(row):
    c = {k: row.get(k) for k in FIELDS}
    for key in ("case_id", "case_type"):
        if not isinstance(c[key], str) or not c[key].strip():
            raise ValueError(f"Missing {key}")
        c[key] = c[key].strip()
    for key in ("src_ip", "dst_ip"):
        c[key] = str(ipaddress.IPv4Address(c[key]))
    for key, lo, hi in (("sid", 0, 2**32-1), ("severity", 1, 4),
                        ("dst_port", 0, 65535), ("prior_alerts_10min", 0, 2**31-1),
                        ("other_targets", 0, 2**31-1), ("other_ports_same_dst", 0, 1)):
        integer(c[key], lo, hi, key)
    if c["prior_alerts_10min"] == 0 and (c["other_targets"] or c["other_ports_same_dst"]):
        raise ValueError("Nonzero history features without prior alerts")
    for who in ANNOTATORS:
        label = c[f"label_{who}"]
        scope, ttl = c[f"scope_{who}"], c[f"ttl_{who}"]
        if who == "B" and label in (None, ""):
            if scope not in (None, "") or ttl not in (None, ""):
                raise ValueError("Missing B label with supplied parameters")
            c[f"label_{who}"] = None
        elif label not in LABELS:
            raise ValueError(f"Invalid label_{who}: {label!r}")
        if label == "DROP":
            if scope not in (None, "") and scope not in SCOPES:
                raise ValueError(f"Invalid scope_{who}")
            if ttl not in (None, ""):
                integer(ttl, 60, 3600, f"ttl_{who}")
        elif scope not in (None, "") or ttl not in (None, ""):
            raise ValueError(f"Parameters on non-DROP label_{who}")
        for field in ("scope", "ttl", "citation"):
            key = f"{field}_{who}"
            if c[key] == "":
                c[key] = None
        if label in LABELS and not str(c.get(f"citation_{who}") or "").strip():
            raise ValueError(f"Missing KB citation_{who}")
    if c["label_B"] is not None:
        a = tuple(c[f"{k}_A"] for k in ("label", "scope", "ttl"))
        b = tuple(c[f"{k}_B"] for k in ("label", "scope", "ttl"))
        if a != b and not str(c["adjudication_note"] or "").strip():
            raise ValueError("A/B disagreement requires an adjudication note")
    return c


def kappa(a, b):
    if len(a) != len(b):
        raise ValueError("Annotation counts differ")
    if not a:
        return None
    n = len(a)
    observed = sum(x == y for x, y in zip(a, b)) / n
    ca, cb = Counter(a), Counter(b)
    expected = sum(ca[k] * cb[k] for k in LABELS) / n**2
    return None if expected == 1 else (observed - expected) / (1 - expected)


def validate_cases(rows, minimum=60):
    cases = [normalize_case(row) for row in rows]
    if len(cases) < minimum:
        raise ValueError(f"Need at least {minimum} completed cases, got {len(cases)}")
    if len({c["case_id"] for c in cases}) != len(cases):
        raise ValueError("Duplicate case identifiers")
    signatures = {tuple(c[k] for k in INPUTS[2:]) for c in cases}
    if len(signatures) != len(cases):
        raise ValueError("Duplicate raw case inputs")
    if {c["label_adjudicated"] for c in cases} != LABELS:
        raise ValueError("The case set must contain all three adjudicated actions")
    both = [c for c in cases if c["label_B"] is not None]
    a, b = [c["label_A"] for c in both], [c["label_B"] for c in both]
    return cases, {"cases": len(cases), "double_labelled": len(both),
                   "raw_agreement": sum(x == y for x, y in zip(a, b)) / len(both) if both else None,
                   "cohen_kappa": kappa(a, b), "adjudicated_labels": dict(Counter(c["label_adjudicated"] for c in cases)),
                   "case_types": dict(Counter(c["case_type"] for c in cases))}


def read_workbook(path):
    from openpyxl import load_workbook
    wb = load_workbook(path, data_only=True, read_only=True)
    try:
        rows = list(wb["Cases"].values)
        header = list(rows[0])
        if not set(FIELDS).issubset(header) or len(set(header)) != len(header):
            raise ValueError("Missing or duplicate workbook columns")
        records = [dict(zip(header, row)) for row in rows[1:]]
        # Blank template rows have a preassigned case_id but no case data.
        records = [r for r in records if any(r.get(k) not in (None, "") for k in FIELDS[1:])]
        info = {str(r[0]): r[1] for r in wb["Thông tin"].values if r and r[0]}
        changes = [list(r) for r in list(wb["Thay đổi V5"].values)[1:] if any(v not in (None, "") for v in r)]
        return records, info, changes
    finally:
        wb.close()


def freeze_payload(kb, cases, info, changes, report):
    return {"schema": "carve-e02-freeze-v1", "kb_sha256": kb_hashes(kb),
            "cases": cases, "cases_sha256": canonical_hash(cases),
            "annotation_metadata": info, "changes": changes, "annotation_report": report}


def verify_freeze(path, kb):
    frozen = json.loads(Path(path).read_text(encoding="utf-8"))
    if frozen.get("schema") != "carve-e02-freeze-v1":
        raise ValueError("Unsupported freeze format; freeze the original workbook again")
    if frozen["kb_sha256"] != kb_hashes(kb):
        raise ValueError("KB changed after freeze")
    cases, report = validate_cases(frozen["cases"])
    if canonical_hash(cases) != frozen["cases_sha256"] or report != frozen["annotation_report"]:
        raise ValueError("Frozen labels or annotation report changed")
    return frozen


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("xlsx")
    parser.add_argument("--kb", required=True)
    parser.add_argument("--freeze", action="store_true")
    parser.add_argument("--out", type=Path)
    args = parser.parse_args()
    rows, info, changes = read_workbook(args.xlsx)
    cases, report = validate_cases(rows)
    independence = next((v for k, v in info.items() if k.startswith("Có ai tham gia tinh chỉnh")), None)
    if str(independence or "").strip().casefold() not in {"không", "khong", "no"}:
        raise ValueError("Declare that V5 creators/annotators did not tune CARVE")
    if not all(str(info.get(k) or "").strip() for k in ("Người tạo V5 (vai trò)", "Người gán nhãn A (vai trò)")):
        raise ValueError("Record creator and annotator roles")
    if report["double_labelled"] and not str(info.get("Người gán nhãn B (vai trò)") or "").strip():
        raise ValueError("Record annotator B role")
    if report["double_labelled"] != len(cases) and not str(info.get("Ghi chú giới hạn") or "").strip():
        raise ValueError("Incomplete second annotation requires a limitation disclosure")
    if not changes:
        raise ValueError("Record V5 changes before freezing")
    payload = freeze_payload(args.kb, cases, info, changes, report)
    path = args.out or Path(args.xlsx).with_name("V5_freeze.json")
    if path.exists():
        old = verify_freeze(path, args.kb)
        if any(old.get(k) != v for k, v in payload.items()):
            raise ValueError("Workbook or metadata changed after freeze")
    elif args.freeze:
        payload["frozen_at"] = datetime.now(timezone.utc).isoformat()
        with path.open("x", encoding="utf-8") as f:
            json.dump(payload, f, ensure_ascii=False, indent=2, allow_nan=False)
    print(json.dumps(report, ensure_ascii=False, indent=2, allow_nan=False))


if __name__ == "__main__":
    try:
        main()
    except (ValueError, KeyError, OSError) as exc:
        sys.exit(str(exc))
