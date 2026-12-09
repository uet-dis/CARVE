"""Synthetic regression checks; these fixtures are not E02 experimental data."""
from pathlib import Path

import pytest

from check_e02 import kappa, normalize_case, read_workbook, validate_cases, kb_hashes
from evaluate_e02 import summarize


def row(**overrides):
    c = dict(case_id="fixture", case_type="synthetic", sid=9000001, severity=1,
             src_ip="10.1.100.10", dst_ip="10.1.200.10", dst_port=5432,
             prior_alerts_10min=0, other_targets=0, other_ports_same_dst=0)
    for who in ("A", "B", "adjudicated"):
        c.update({f"label_{who}": "DROP", f"scope_{who}": "flow",
                  f"ttl_{who}": 900, f"citation_{who}": "synthetic fixture"})
    c.update(overrides)
    return c


@pytest.mark.parametrize("overrides", [
    {"severity": 0}, {"severity": True}, {"src_ip": "bad"}, {"dst_port": 65536},
    {"other_targets": 1}, {"ttl_A": 0}, {"scope_A": "invalid"}, {"citation_A": ""},
    {"label_B": "log_only", "scope_B": None, "ttl_B": None},
])
def test_invalid_cases(overrides):
    with pytest.raises(ValueError):
        normalize_case(row(**overrides))


def test_kappa():
    assert kappa(["DROP", "log_only"], ["DROP", "log_only"]) == 1
    assert kappa(["DROP"], ["DROP"]) is None


def test_duplicate_cases():
    with pytest.raises(ValueError, match="Duplicate"):
        validate_cases([row(), row(case_id="another")], minimum=2)


def test_missing_kb(tmp_path):
    with pytest.raises(ValueError, match="Incomplete KB"):
        kb_hashes(tmp_path)


def test_template_is_not_results():
    records, _, _ = read_workbook(Path(__file__).with_name("e02_V5_cases.xlsx"))
    assert not records


def test_metrics_distinguish_abstention():
    def pred(ref, got):
        return dict(reference=ref, predicted=got, reference_scope=None, reference_ttl=None,
                    predicted_scope=None, predicted_ttl=None)
    r = summarize([pred("DROP", "DROP"), pred("log_only", "abstain"),
                   pred("abstain", "abstain"), pred("abstain", "DROP")])
    assert r["agreement"] == 1
    assert r["coverage"] == 0.5
    assert r["three_way_accuracy"] == 0.5
    assert r["correct_abstain"] == 1 and r["drop_on_reference_abstain"] == 1
