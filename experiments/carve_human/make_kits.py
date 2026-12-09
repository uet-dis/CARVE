#!/usr/bin/env python3
"""Workbooks for the two human tasks of the CARVE todo (E01 normalization, E02 V5 labels).

Only facts read mechanically from the knowledge base are pre-filled (signature id, severity,
title, the verbatim **Response** prose, detection logic, zone pairs the signature can fire
on, the policy matrix). Every decision column is left blank: the todo requires that a person
who did not write the synthesizer makes them. LLM assistance is allowed if declared (model,
steps, chat log) and every row is checked by the person; the declaration is carried into the results.

Usage (from intelligence-layer/):
  /home/dis/deploy/venv/bin/python ../experiments/carve_human/make_kits.py
writes experiments/carve_human/e01_V0.xlsx .. e01_V4.xlsx and e02_V5_cases.xlsx
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
IL = HERE.parents[1] / "intelligence-layer"
sys.path.insert(0, str(IL))
from openpyxl import Workbook  # noqa: E402
from openpyxl.styles import Alignment, Font, PatternFill  # noqa: E402
from openpyxl.worksheet.datavalidation import DataValidation  # noqa: E402

from src.compiler.kb import KBSnapshot  # noqa: E402

KBS = {"V0": IL / "knowledge_v2",
       **{f"V{i}": HERE.parent / "compiled_policy" / "kb_variants" / d
          for i, d in enumerate(["v1_new_sigs", "v2_new_zone", "v3_retune", "v4_all"], 1)}}
_RESPONSE = re.compile(r"\*\*Response\*\*:\s*([^·\n]+)")
_FP = re.compile(r"\*\*FP likelihood\*\*:\s*([^·\n]+)")
HEAD = Font(bold=True, color="FFFFFF")
HFILL = PatternFill("solid", fgColor="1F4E79")
GIVEN = PatternFill("solid", fgColor="E7E6E6")      # pre-filled facts (do not edit)
TODO = PatternFill("solid", fgColor="FFF2CC")       # to be decided by the normalizer
WRAP = Alignment(wrap_text=True, vertical="top")

COND = ["signature", "severity", "source_zone", "destination_zone", "policy_verdict", "protected",
        "prior_alerts", "other_targets", "other_ports"]
OUT = ["action", "scope", "ttl", "confidence", "citations"]

GUIDE_E01 = """CHUẨN HOÁ RESPONSE ENTRIES CHO BASELINE TẤT ĐỊNH (E01) — {kb}

Ai làm: một người KHÔNG tham gia viết synthesizer/prompt của CARVE. Được dùng LLM hỗ trợ (không dùng gpt-oss-120b/qwen-3.8-27b), nhưng phải khai báo ở sheet "Thông tin", nộp log chat, và tự rà từng dòng với KB. Xem YEU_CAU_E01_E02.md mục 1.4.
Bấm giờ: ghi tổng số phút ở ô B3 sheet "Thông tin" (chỉ thời gian làm, không tính đọc hướng dẫn này).

Nguồn: thư mục KB {path} (zones.md, policy-matrix.md, sids.md, invariants.md, assets.md, severity-scoring.md, baselines.md).
Chỉ dùng thông tin trong KB. Không được xem nhãn grader, kết quả CARVE hay file chấm điểm.

Việc cần làm, trên sheet "Entries":
1. Mỗi dòng xám là một signature đã có sẵn dữ kiện (SID, severity, đoạn Response nguyên văn, logic phát hiện, các cặp zone signature có thể bắn).
   Bạn điền các cột vàng: điều kiện (khi nào entry áp dụng) và kết quả.
2. Các dòng "Chính sách chung" (protected, external, P3/P4, signature lạ...) cũng cần quyết định nếu KB có nói.
3. Được thêm dòng (một signature có thể cần nhiều entry, ví dụ khác nhau theo verdict hoặc theo lịch sử). Copy dòng và sửa.
4. Cột điều kiện: để TRỐNG = không ràng buộc (khớp mọi giá trị). Nhiều giá trị cách nhau bằng dấu phẩy.
   Giá trị hợp lệ xem sheet "Mã hoá". Ví dụ source_zone = WEB,APP-GW ; severity = P1,P2 ; protected = false.
5. action: drop / log_only / abstain. Nếu KB KHÔNG đủ để quyết định thì chọn abstain (đừng đoán).
   Với drop phải điền đủ scope (flow/pair/host), ttl (giây, số nguyên), confidence (0–1), citations (vd: SID 9000001; policy-matrix WEB->DB-OLTP).
   Nếu bạn dùng một giá trị mặc định chung (vd ttl 1800 cho mọi drop), ghi nó ở sheet "Thông tin" mục "Mặc định đã dùng".
6. Khi nhiều entry cùng khớp một alert mà kết quả khác nhau, hệ thống sẽ abstain (không chọn hộ). Bạn không cần tự xử lý xung đột,
   nhưng nên ghi chú ở cột notes nếu thấy KB mâu thuẫn.
7. Dòng có cột "skip" = x sẽ bị bỏ qua (dùng cho dòng bạn thấy không cần entry).

Với V1–V4: bắt đầu từ file V0 đã làm xong (copy các cột vàng sang), chỉ sửa chỗ KB thay đổi. Script sẽ tự đếm số trường đã sửa so với V0.

Xong thì gửi lại file .xlsx. Chuyển sang JSON và kiểm tra:  python experiments/carve_human/convert_e01.py e01_V0.xlsx
"""

GUIDE_E02 = """TẠO KB V5 HELD-OUT VÀ GÁN NHÃN ĐỘC LẬP (E02)

Ai làm: người tạo V5 KHÔNG tham gia tinh chỉnh CARVE. Hai người gán nhãn độc lập (A và B), không trao đổi trước khi gán xong.
Được dùng LLM nếu khai báo ở sheet "Thông tin" và nộp log chat; A và B dùng chat riêng, tốt nhất hai model khác nhau (xem YEU_CAU_E01_E02.md mục 1.4).

Bước 1 — Tạo V5 (người tạo):
  Copy thư mục KB V0 (intelligence-layer/knowledge_v2) thành V5, rồi sửa trên fabric hiện tại, gồm ít nhất:
  - policy và/hoặc signature mới (viết đúng format các mục ## SID trong sids.md, có dòng **Response**);
  - paraphrase: viết lại prose của vài signature cũ bằng câu khác nghĩa không đổi;
  - ngoại lệ (vd "không chặn nếu nguồn là ..."), điều kiện correlation ("DROP sau khi có alert trước đó");
  - trường hợp mâu thuẫn giữa hai tài liệu, và trường hợp thiếu evidence (KB không nói gì).
  Ghi danh sách thay đổi vào sheet "Thay đổi V5".

Bước 2 — Viết ca (người tạo): sheet "Cases", ít nhất 60 ca KHÁC NHAU. Mỗi ca là một alert:
  SID, severity, src_ip, dst_ip, dst_port, và lịch sử (số alert trước đó từ cùng nguồn trong 10 phút, số đích khác, có port khác trên cùng đích không).
  Trộn đủ loại: bị chặn, chỉ log, nên abstain; trên cặp zone DENY và ALLOW; nguồn protected; SID lạ.

Bước 3 — Gán nhãn (A và B, độc lập): mỗi người điền cột của mình: label (DROP/log_only/abstain), scope, ttl nếu xác định được, citation KB.
  "abstain" = KB không đủ để quyết. Không coi "không rõ" là benign.

Bước 4 — Hoà giải: hai người xem các dòng khác nhau, thống nhất cột adjudicated_* và ghi lý do. Nếu chỉ có một người gán, người thứ hai rà các ca khó và ghi rõ ở "Thông tin".

Bước 5 — Đóng băng: chạy  python experiments/carve_e02/check_e02.py e02_V5_cases.xlsx --kb <thư mục V5> --freeze
  Script kiểm tra định dạng, tính độ đồng thuận (Cohen kappa), và ghi hash của KB + nhãn. Sau bước này KHÔNG sửa nhãn nữa.
"""


def _header(ws, cols, widths):
    ws.append(cols)
    for i, c in enumerate(ws[1], 1):
        c.font, c.fill, c.alignment = HEAD, HFILL, WRAP
        ws.column_dimensions[c.column_letter].width = widths.get(cols[i - 1], 14)
    ws.freeze_panes = "B2"


def _guide(ws, text):
    for line in text.splitlines():
        ws.append([line])
    ws.column_dimensions["A"].width = 160


def e01(name: str, root: Path, out: Path):
    kb = KBSnapshot.load(root)
    wb = Workbook()
    _guide(wb.active, GUIDE_E01.format(kb=name, path=root.relative_to(HERE.parents[1])))
    wb.active.title = "Hướng dẫn"

    info = wb.create_sheet("Thông tin")
    for row in (["KB", name], ["Người chuẩn hoá (vai trò, không cần tên)", ""], ["Tổng số phút", ""],
                ["Có tham gia viết CARVE? (phải là Không)", ""], ["Mặc định đã dùng", ""],
                ["Có dùng LLM? (Có/Không)", ""], ["Model LLM và dùng cho bước nào", ""],
                ["Số dòng đã sửa sau khi LLM đề xuất", ""], ["kb_digest", kb.digest]):
        info.append(row)
    info.column_dimensions["A"].width, info.column_dimensions["B"].width = 42, 60

    ws = wb.create_sheet("Entries")
    given = ["row", "kind", "sid", "kb_severity", "title", "response_prose (nguyên văn)", "detection_logic",
             "fires_on_zone_pairs", "fp_likelihood"]
    cols = given + [f"when_{c}" for c in COND] + OUT + ["notes", "skip"]
    _header(ws, cols, {"title": 28, "response_prose (nguyên văn)": 46, "detection_logic": 40,
                       "fires_on_zone_pairs": 30, "notes": 30, "citations": 24})
    n = 0

    def add(kind, sid="", sev="", title="", resp="", logic="", pairs="", fp=""):
        nonlocal n
        n += 1
        ws.append([n, kind, sid, sev, title, resp, logic, pairs, fp] + [""] * (len(COND) + len(OUT) + 2))
        r = ws.max_row
        for j, c in enumerate(ws[r], 1):
            c.alignment = WRAP
            c.fill = GIVEN if j <= len(given) else TODO

    for k in ("Chính sách chung: nguồn thuộc tập protected (invariants.md never_block)",
              "Chính sách chung: nguồn ngoài fabric (EXTERNAL)",
              "Chính sách chung: alert P3/P4 (severity-scoring.md)",
              "Chính sách chung: signature không có trong catalogue (signature = unknown)"):
        add(k)
    for sid in sorted(kb.sids):
        s = kb.sids[sid]
        m, fp = _RESPONSE.search(s.section), _FP.search(s.section)
        pairs = kb.sid_pairs(sid)
        add("signature", sid, f"P{s.severity}", s.msg, m.group(1).strip() if m else "(không có dòng Response)",
            s.logic.strip(), "mọi cặp" if pairs is None else "; ".join(f"{a}->{b}" for a, b in sorted(pairs)),
            fp.group(1).strip() if fp else "")

    last = 400
    def dv(values, col):
        v = DataValidation(type="list", formula1='"' + ",".join(values) + '"', allow_blank=True)
        ws.add_data_validation(v)
        v.add(f"{col}2:{col}{last}")
    idx = {c: ws.cell(1, i).column_letter for i, c in enumerate(cols, 1)}
    dv(["drop", "log_only", "abstain"], idx["action"])
    dv(["flow", "pair", "host"], idx["scope"])
    dv(["x"], idx["skip"])

    enc = wb.create_sheet("Mã hoá")
    zones = kb.zone_names() + ["EXTERNAL"]
    for row in (["trường", "giá trị hợp lệ (cách nhau bằng dấu phẩy)"],
                ["signature", "số SID (vd 9000001) hoặc unknown"],
                ["severity", "P1, P2, P3, P4"], ["source_zone / destination_zone", ", ".join(zones)],
                ["policy_verdict", "ALLOW, DENY, INTRA (cùng zone), EXTERNAL (một đầu ngoài fabric)"],
                ["protected", "true, false"], ["prior_alerts", "0, 1 (1 = có ít nhất một alert trước đó từ nguồn trong 10 phút)"],
                ["other_targets", "0, 1, 2 (2 = từ 2 đích khác trở lên)"], ["other_ports", "0, 1 (1 = đã có alert port khác trên cùng đích)"],
                ["ttl", "số giây nguyên"], ["confidence", "số từ 0 đến 1"]):
        enc.append(row)
    enc.column_dimensions["A"].width, enc.column_dimensions["B"].width = 30, 110

    mx = wb.create_sheet("Policy matrix")
    mx.append(["src \\ dst"] + kb.zone_names())
    for a in kb.zone_names():
        mx.append([a] + [kb.verdict(a, b) for b in kb.zone_names()])
    wb.save(out)
    return len(kb.sids)


def e02(out: Path):
    kb = KBSnapshot.load(KBS["V0"])
    wb = Workbook()
    _guide(wb.active, GUIDE_E02)
    wb.active.title = "Hướng dẫn"
    info = wb.create_sheet("Thông tin")
    for row in (["Người tạo V5 (vai trò)", ""], ["Người gán nhãn A (vai trò)", ""], ["Người gán nhãn B (vai trò)", ""],
                ["Có ai tham gia tinh chỉnh CARVE? (phải là Không)", ""], ["Thư mục KB V5", ""], ["Ghi chú giới hạn", ""],
                ["LLM dùng khi tạo V5 và viết ca (model / Không)", ""], ["LLM người gán nhãn A dùng (model / Không)", ""],
                ["LLM người gán nhãn B dùng (model / Không)", ""]):
        info.append(row)
    info.column_dimensions["A"].width, info.column_dimensions["B"].width = 46, 60
    ch = wb.create_sheet("Thay đổi V5")
    _header(ch, ["change_id", "file", "loại (policy/signature mới, paraphrase, ngoại lệ, correlation, mâu thuẫn, thiếu evidence)", "mô tả"],
            {"mô tả": 80, "loại (policy/signature mới, paraphrase, ngoại lệ, correlation, mâu thuẫn, thiếu evidence)": 50})
    ws = wb.create_sheet("Cases")
    case_cols = ["case_id", "case_type", "sid", "severity", "src_ip", "dst_ip", "dst_port",
                 "prior_alerts_10min", "other_targets", "other_ports_same_dst"]
    lab = []
    for who in ("A", "B", "adjudicated"):
        lab += [f"label_{who}", f"scope_{who}", f"ttl_{who}", f"citation_{who}"]
    cols = case_cols + lab + ["adjudication_note"]
    _header(ws, cols, {"adjudication_note": 40, "citation_A": 22, "citation_B": 22, "citation_adjudicated": 22})
    for i in range(1, 81):
        ws.append([f"C{i:03d}"] + [""] * (len(cols) - 1))
    idx = {c: ws.cell(1, i).column_letter for i, c in enumerate(cols, 1)}
    for who in ("A", "B", "adjudicated"):
        v = DataValidation(type="list", formula1='"DROP,log_only,abstain"', allow_blank=True)
        ws.add_data_validation(v)
        v.add(f"{idx['label_' + who]}2:{idx['label_' + who]}400")
        v2 = DataValidation(type="list", formula1='"flow,pair,host"', allow_blank=True)
        ws.add_data_validation(v2)
        v2.add(f"{idx['scope_' + who]}2:{idx['scope_' + who]}400")
    z = wb.create_sheet("Zones (V0)")
    z.append(["zone", "cidr"])
    for name, d in kb.zones.items():
        z.append([name, d["cidr"]])
    z.append([])
    z.append(["protected (never_block)", ", ".join(kb.never_block)])
    wb.save(out)


if __name__ == "__main__":
    for name, root in KBS.items():
        n = e01(name, root, HERE / f"e01_{name}.xlsx")
        print(f"e01_{name}.xlsx  ({n} signatures)")
    e02(HERE.parent / "carve_e02" / "e02_V5_cases.xlsx")
    print("e02_V5_cases.xlsx")
