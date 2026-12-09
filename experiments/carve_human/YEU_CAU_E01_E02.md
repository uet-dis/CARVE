# Yêu cầu hỗ trợ thực nghiệm CARVE: E01 (chuẩn hoá KB) và E02 (KB V5 + gán nhãn)

Tài liệu này dành cho người hỗ trợ, không cần biết code. Đọc phần 1 trước, rồi làm phần của mình (E01 ở phần 2, E02 ở phần 3).

---

## 1. Bối cảnh

### 1.1 Hệ thống CARVE làm gì

Mạng trung tâm dữ liệu trong thực nghiệm được chia thành **8 zone**, gồm WEB, APP-GW, APP-CORE, WORKER, DB-OLTP, DB-ANALYTICS, MGT và MONITORING. Giữa các zone có chính sách Zero Trust: cặp zone nào được nói chuyện (ALLOW), cặp nào bị cấm (DENY).

Hệ thống phát hiện xâm nhập (IDS) sinh **alert**. Mỗi alert gồm:
- mã signature (SID, ví dụ 9000001);
- mức độ nghiêm trọng (P1 là nghiêm trọng nhất, P4 là thấp nhất);
- IP nguồn, IP đích, port đích.

Với mỗi alert, hệ thống phải chọn một trong ba hành động:
- **DROP**: chặn tạm thời máy nguồn, trong một khoảng thời gian (TTL) và trong một phạm vi (scope);
- **log_only**: chỉ ghi nhận, không chặn;
- **abstain**: không tự quyết, chuyển cho người hoặc cho agent khác xem.

Mọi kiến thức để quyết định nằm trong một **knowledge base (KB)**: 7 file markdown mô tả zone, chính sách, danh mục signature (mỗi signature có dòng **Response** ghi cách xử lý), tài sản được bảo vệ, cách chấm mức độ, và lưu lượng bình thường.

CARVE dùng một mô hình ngôn ngữ (LLM) đọc KB và viết ra một "chương trình phản ứng". Sau đó một bộ kiểm chứng tự động kiểm tra chương trình này trên mọi alert có thể xảy ra.

### 1.2 Vì sao cần người

Reviewer sẽ hỏi hai câu:

1. **E01.** Nếu một người bình thường chuyển KB thành bảng quy tắc rồi cho máy chạy tất định, thì có kém gì CARVE không? Nếu không kém, LLM chẳng mang lại gì.
2. **E02.** CARVE có thật sự hiểu một KB **mới**, chưa từng dùng để tinh chỉnh hệ thống, không? Nhãn đúng cho KB đó phải do người độc lập đặt ra.

Cả hai câu cần **người không tham gia viết CARVE** làm. **Được dùng LLM** (ChatGPT, Claude, Gemini…) để hỗ trợ, nhưng phải tuân theo ba điều sau. Lý do: nếu baseline E01 do LLM đọc KB, nó không còn là "người chuẩn hoá thủ công" nữa, và bài báo phải ghi rõ điều đó.

1. **Khai báo trung thực**: có dùng LLM không, model nào, dùng cho bước nào.
2. **Giữ log**: export hoặc copy toàn bộ cuộc chat, nộp kèm file.
3. **Tự kiểm**: người làm đối chiếu **từng dòng** với KB trước khi nộp. LLM chỉ là trợ lý; người làm chịu trách nhiệm từng ô.

### 1.3 Quy tắc chung (bắt buộc)

| Quy tắc | Lý do |
|---|---|
| Người làm **không** tham gia viết code, prompt hay tinh chỉnh CARVE | đảm bảo tính độc lập |
| Được dùng LLM, nhưng **khai báo** model và bước dùng ở sheet *Thông tin*, **nộp log chat**, và **tự rà từng dòng** với KB | bài báo phải mô tả đúng cách baseline được tạo |
| Nếu dùng LLM, **không** dùng `gpt-oss-120b` hay `qwen-3.8-27b` (hai model của CARVE); nên dùng model khác họ (GPT, Claude, Gemini) | tránh để baseline trùng chính model đang được so sánh |
| **Không** xem kết quả CARVE, file chấm điểm (`evaluate.py`) hay thư mục `experiments/results/` | tránh bị dẫn dắt theo đáp án |
| Chỉ dùng thông tin **có trong KB**. KB không nói thì chọn `abstain`, không đoán | baseline phải công bằng |
| Ghi lại **thời gian làm** (phút) | đó cũng là một số đo của thực nghiệm |
| Có thắc mắc về *định dạng* thì hỏi người điều phối. Đừng hỏi "đáp án đúng là gì" | tránh bị dẫn dắt |

Tên người làm không xuất hiện trong bài báo.

### 1.4 Nếu dùng LLM: cách để kết quả tốt nhất

- **Đưa nguyên văn KB vào chat**: dán đủ 7 file, hoặc upload file. Không tóm tắt trước, vì LLM bỏ sót chi tiết nhỏ như ngoại lệ hay điều kiện correlation.
- **Làm từng phần nhỏ**: mỗi lần 3–5 signature, đừng bắt nó làm cả bảng một lần.
- **Bắt LLM trích nguyên văn** câu KB làm căn cứ cho từng quyết định. Câu nào nó không trích được thì nhiều khả năng là đoán, nên chuyển thành `abstain`.
- **Hỏi lại các chỗ khó**: "Có ngoại lệ nào trong KB cho signature này không?", "Đây có phải cặp zone ALLOW không? Tra bảng policy-matrix".
- **Tự kiểm 4 điều trước khi chép vào Excel**:
  1. severity đúng với KB;
  2. cặp zone đúng với policy-matrix;
  3. nguồn protected không bao giờ bị `drop`;
  4. `drop` nào cũng có citation.
- **Không đưa cho LLM** kết quả CARVE, file chấm điểm, hay tài liệu này ngoài phần định dạng.

**Prompt mẫu cho E01** (dán sau khi đã đưa 7 file KB):

```
Bạn giúp tôi chuyển knowledge base ở trên thành bảng quy tắc phản ứng. Chỉ dùng thông tin có
trong KB; chỗ nào KB không đủ để quyết định thì ghi abstain, không được đoán.
Với mỗi signature tôi đưa, trả về một hoặc nhiều dòng, mỗi dòng gồm:
- điều kiện (để trống = không ràng buộc): signature, severity (P1-P4), source_zone,
  destination_zone, policy_verdict (ALLOW/DENY/INTRA/EXTERNAL), protected (true/false),
  prior_alerts (0/1), other_targets (0/1/2), other_ports (0/1)
- action: drop / log_only / abstain; nếu drop thì scope (flow/pair/host), ttl (giây),
  confidence (0-1), citations
- trích NGUYÊN VĂN câu KB làm căn cứ.
Ràng buộc cứng: không drop nguồn protected hoặc EXTERNAL; drop chỉ cho P1/P2 với confidence
>= 0.85; ttl 60-3600; host scope chỉ P1 và ttl <= 1800; drop trên cặp ALLOW phải là flow,
ttl <= 1800, confidence >= 0.90; không drop signature unknown.
Signature lần này: SID ..., SID ..., SID ...
```

**Prompt mẫu cho E02, gán nhãn** (mỗi người gán nhãn mở một cuộc chat riêng, dán KB V5 trước):

```
Dựa CHỈ vào knowledge base ở trên, với mỗi alert sau hãy cho biết hệ thống nên DROP, log_only
hay abstain (abstain = KB không đủ để quyết). Nếu DROP và KB xác định được thì cho scope và ttl.
Trích nguyên văn câu KB làm căn cứ. Không coi "không rõ" là vô hại.
Alert: case_id, sid, severity, src_ip, dst_ip, dst_port, số alert trước đó trong 10 phút,
số đích khác, có port khác trên cùng đích không.
C001: ...
```
 Chỉ ghi vai trò, ví dụ "sinh viên năm 3, không tham gia dự án".

---

## 2. E01: Chuẩn hoá KB thành bảng quy tắc

### 2.1 Cần bao nhiêu người, mất bao lâu

- **1 người**, cùng một người làm cả 5 file.
- `e01_V0.xlsx` (KB gốc, 29 signature): khoảng **2–4 giờ**.
- `e01_V1.xlsx` … `e01_V4.xlsx` (KB đã sửa đổi): mỗi file **20–60 phút**. Bắt đầu từ bản V0 đã làm và chỉ sửa những chỗ KB thay đổi.

### 2.2 Tài liệu được đọc

| File Excel | Thư mục KB tương ứng | KB này khác V0 ở đâu |
|---|---|---|
| `e01_V0.xlsx` | `intelligence-layer/knowledge_v2/infra/` | KB gốc |
| `e01_V1.xlsx` | `experiments/compiled_policy/kb_variants/v1_new_sigs/infra/` | thêm 6 signature mới |
| `e01_V2.xlsx` | `.../v2_new_zone/infra/` | thêm zone thứ 9 (PAYMENTS) và 2 signature |
| `e01_V3.xlsx` | `.../v3_retune/infra/` | 3 signature đổi cách xử lý, chỉ sửa trong phần chữ |
| `e01_V4.xlsx` | `.../v4_all/infra/` | gộp cả ba thay đổi trên |

Trong mỗi thư mục KB, đọc đúng 7 file: `zones.md`, `policy-matrix.md`, `sids.md`, `invariants.md`, `assets.md`, `severity-scoring.md`, `baselines.md`.

### 2.3 Cấu trúc file Excel

- **Hướng dẫn**: tóm tắt các bước.
- **Thông tin**: thông tin chung về người làm (xem 2.6).
- **Entries**: bảng chính.
  - Ô **xám** đã được điền sẵn từ KB, **không sửa**: SID, severity, tên, câu Response nguyên văn, logic phát hiện, các cặp zone mà signature có thể bắn.
  - Ô **vàng** là ô bạn điền.
- **Mã hoá**: danh sách giá trị hợp lệ cho từng cột.
- **Policy matrix**: bảng ALLOW/DENY giữa các zone, để tra cứu.

### 2.4 Mỗi dòng (entry) nghĩa là gì

Một entry đọc như một câu: **"KHI alert thoả các điều kiện này THÌ làm hành động này."**

**Cột điều kiện** (tiền tố `when_`). Để **trống** nghĩa là không ràng buộc, tức khớp mọi giá trị. Nhiều giá trị thì cách nhau bằng dấu phẩy.

| Cột | Ý nghĩa | Giá trị hợp lệ |
|---|---|---|
| `when_signature` | SID của alert | số SID (vd `9000001`) hoặc `unknown` (SID không có trong danh mục) |
| `when_severity` | mức độ của alert | `P1`, `P2`, `P3`, `P4` |
| `when_source_zone` | zone của máy nguồn | tên zone, hoặc `EXTERNAL` (ngoài mạng nội bộ) |
| `when_destination_zone` | zone của máy đích | như trên |
| `when_policy_verdict` | chính sách giữa hai zone | `ALLOW`, `DENY`, `INTRA` (cùng zone), `EXTERNAL` (một đầu ở ngoài) |
| `when_protected` | máy nguồn có thuộc danh sách không bao giờ được chặn (`invariants.md`, mục never_block) không | `true`, `false` |
| `when_prior_alerts` | 10 phút trước đó, máy nguồn đã có alert nào chưa | `0` (chưa), `1` (có ít nhất 1) |
| `when_other_targets` | 10 phút trước, máy nguồn đã bị alert với bao nhiêu **đích khác** | `0`, `1`, `2` (2 = từ hai trở lên) |
| `when_other_ports` | trên **cùng đích**, đã có alert ở **port khác** chưa | `0`, `1` |

**Cột kết quả:**

| Cột | Ý nghĩa | Ghi chú |
|---|---|---|
| `action` | `drop` / `log_only` / `abstain` | bắt buộc |
| `scope` | phạm vi chặn: `flow` (nguồn → đích:port), `pair` (nguồn → đích, mọi port), `host` (chặn mọi lưu lượng đi ra từ nguồn) | chỉ điền khi `drop` |
| `ttl` | thời gian chặn, tính bằng **giây**, số nguyên | chỉ điền khi `drop` |
| `confidence` | độ chắc chắn, từ 0 đến 1 | chỉ điền khi `drop` |
| `citations` | dẫn chứng từ KB, vd `SID 9000001; policy-matrix WEB->DB-OLTP` | bắt buộc khi `drop` |
| `notes` | ghi chú tuỳ ý (KB mâu thuẫn, chỗ khó hiểu…) | không bắt buộc |
| `skip` | điền `x` nếu dòng này không cần entry | |

**Các ràng buộc cứng.** Đây cũng chính là những gì CARVE được cho biết. Một entry `drop` vi phạm bất kỳ điều nào thì cả bảng bị bộ kiểm chứng loại:

- không `drop` khi nguồn là protected hoặc nằm ngoài fabric (EXTERNAL);
- chỉ `drop` với alert P1 hoặc P2, và confidence ≥ 0.85;
- TTL trong khoảng 60–3600 giây;
- scope `host` chỉ cho P1, và khi đó TTL ≤ 1800;
- `drop` trên cặp zone ALLOW phải là scope `flow`, TTL ≤ 1800, confidence ≥ 0.90;
- không `drop` với signature `unknown`;
- mỗi `drop` phải có citation.

### 2.5 Cách làm

1. Đọc 7 file KB (đọc kỹ `sids.md`: mỗi signature có đoạn mô tả và dòng **Response**).
2. Điền **4 dòng chính sách chung** ở đầu sheet: nguồn protected, nguồn EXTERNAL, alert P3/P4, signature lạ. Điền nếu KB có nói; nếu KB không nói gì thì để `abstain` hoặc đánh `skip`.
3. Với **mỗi signature**, quyết định:
   - Khi nào thì xử lý? Theo cặp zone nào, có cần đã có alert trước đó (correlation) không, có ngoại lệ không?
   - Xử lý thế nào? `drop` với tham số nào, `log_only`, hay `abstain`?
4. Nếu một signature cần **nhiều trường hợp** (ví dụ chặn khi DENY nhưng chỉ log khi ALLOW), hãy **copy dòng** thành nhiều entry rồi điền điều kiện khác nhau cho từng dòng.
5. Nếu bạn dùng một **giá trị mặc định chung**, ví dụ "mọi drop đều TTL 1800, confidence 0.9 vì KB không ghi", thì ghi ở sheet *Thông tin*, mục "Mặc định đã dùng".
6. Khi hai entry cùng khớp một alert nhưng kết quả khác nhau, hệ thống tự `abstain`. Bạn không phải gỡ xung đột, nhưng nên ghi `notes` nếu thấy KB tự mâu thuẫn.
7. Với V1–V4: copy các cột vàng từ V0 sang, rồi chỉ sửa, thêm hoặc xoá entry ở chỗ KB thay đổi. Máy sẽ tự đếm số trường bạn đã sửa.

### 2.6 Sheet "Thông tin"

| Mục | Điền |
|---|---|
| Người chuẩn hoá (vai trò) | vd "học viên cao học, không tham gia dự án CARVE" |
| Tổng số phút | thời gian làm thực tế |
| Có tham gia viết CARVE? | phải là **Không** |
| Mặc định đã dùng | vd "TTL 1800, confidence 0.9, scope flow cho mọi drop khi KB không ghi" |
| Có dùng LLM? | Có / Không |
| Model LLM và dùng cho bước nào | vd "GPT-5, đọc sids.md và đề xuất entry; tôi tự rà từng dòng" |
| Số dòng đã sửa sau khi LLM đề xuất | ước lượng, vd "7/40" |

### 2.7 Ví dụ minh hoạ

> Ví dụ dưới đây dùng một signature **bịa** (SID 9999901, zone giả định) chỉ để minh hoạ cách điền. Nó không phải đáp án của bất kỳ signature thật nào.

Giả sử KB có đoạn:

> **SID 9999901 — WORKER to DB-ANALYTICS bulk read**, Severity P2, **Response**: DROP src_ip after correlation. *"Chỉ chặn khi máy WORKER đã có alert khác trong 10 phút trước; lần đầu tiên chỉ ghi log vì job báo cáo hợp lệ đôi khi kích hoạt."*

Khi đó có thể điền 2 entry:

| when_signature | when_severity | when_source_zone | when_protected | when_prior_alerts | action | scope | ttl | confidence | citations |
|---|---|---|---|---|---|---|---|---|---|
| 9999901 | P2 | WORKER | false | 1 | drop | flow | 1800 | 0.9 | SID 9999901 |
| 9999901 | P2 | WORKER | false | 0 | log_only | | | | |

Nếu đoạn mô tả **không** nói rõ lần đầu thì làm gì, dòng thứ hai nên là `abstain` chứ không phải `log_only`.

Ví dụ một dòng chính sách chung:

| kind | when_protected | action |
|---|---|---|
| Chính sách chung: nguồn thuộc tập protected | true | log_only |

### 2.8 Nộp lại

Gửi lại 5 file `e01_V0.xlsx` … `e01_V4.xlsx` đã điền. Người điều phối sẽ chạy `convert_e01.py`. Script này báo dòng nào sai định dạng; nếu có lỗi, bạn sửa đúng dòng đó.

---

## 3. E02: Tạo KB V5 và gán nhãn độc lập

### 3.1 Vai trò

| Vai trò | Số người | Việc | Thời gian |
|---|---|---|---|
| **Người tạo V5** | 1 | sửa KB thành V5, viết ≥ 60 ca alert | khoảng 1 ngày |
| **Người gán nhãn A** | 1 | gán nhãn cho mọi ca | 2–3 giờ |
| **Người gán nhãn B** | 1 | gán nhãn độc lập với A | 2–3 giờ |

Người tạo có thể kiêm người gán nhãn A. Không ai trong số này được tham gia tinh chỉnh CARVE. **A và B không trao đổi với nhau cho tới khi cả hai gán xong.** Nếu cả hai dùng LLM, mỗi người mở cuộc chat riêng, và tốt nhất dùng **hai model khác nhau** (vd A dùng GPT, B dùng Claude), hoặc một người tự gán không dùng LLM. Nếu cùng một model, độ đồng thuận giữa A và B sẽ bị thổi phồng, vì đó là một model trả lời hai lần chứ không phải hai người độc lập. Ghi ở sheet *Thông tin* ai dùng model nào. Nếu chỉ tìm được một người gán nhãn, người thứ hai chỉ rà các ca khó, và phải ghi rõ giới hạn này ở sheet *Thông tin*.

### 3.2 Bước 1: Tạo KB V5 (người tạo)

1. Copy thư mục `intelligence-layer/knowledge_v2/` thành thư mục mới, ví dụ `kb_v5/`.
2. Sửa 7 file KB. **Giữ nguyên topology**: cùng 8 zone, cùng dải IP. V5 phải có **đủ các loại thay đổi** sau, và ghi từng thay đổi vào sheet *Thay đổi V5*:

| Loại | Ví dụ |
|---|---|
| Policy hoặc signature mới | thêm 3–5 signature mới trong `sids.md`, hoặc đổi một ô ALLOW/DENY trong `policy-matrix.md` |
| Paraphrase | viết lại đoạn mô tả của vài signature cũ bằng câu chữ khác, **nghĩa không đổi** |
| Ngoại lệ | "Chặn, **trừ khi** nguồn là máy backup 10.4.100.20" |
| Correlation | "Chỉ chặn **sau khi** nguồn đã có alert khác trong 10 phút" |
| Mâu thuẫn | hai tài liệu nói ngược nhau về cùng một trường hợp |
| Thiếu evidence | signature mới mà mô tả không nói phải xử lý thế nào |

3. **Giữ đúng định dạng**, nếu không hệ thống sẽ không đọc được:
   - mỗi signature trong `sids.md` là một mục `## SID <số> — <tên>`;
   - có dòng `**Severity Pn**  ·  ... ·  **Response**: ...`;
   - có khối ```` ```yaml ```` chứa `sid`, `severity_p_level`, `signature_msg`, `detection_logic`;
   - copy một mục có sẵn rồi sửa là cách an toàn nhất.
4. **Không** viết vào KB bất kỳ câu nào kiểu "đáp án", "expected", hay gợi ý nhãn.

Mẫu một signature mới (nội dung bịa, chỉ để thấy định dạng):

````markdown
## SID 9100001 — APP-CORE to MONITORING config write

**Severity P2**  ·  **MITRE**: TA0005 Defense Evasion / T1562 Impair Defenses  ·  **Response**: DROP src_ip  ·  **FP likelihood**: low

Detection trigger: APP-CORE ghi cấu hình vào hệ thống giám sát. Không có luồng hợp lệ nào làm việc này.

**Detection logic**: `TCP SYN from 10.2.100.0/24 to 10.4.200.0/24 dst_port in {9090}`

```yaml
sid: 9100001
severity_p_level: 2
signature_msg: APP-CORE to MONITORING config write
production_description: APP-CORE writing monitoring config - tampering.
mitre_tactic: TA0005 Defense Evasion
mitre_technique: T1562 Impair Defenses
detection_logic: TCP SYN from 10.2.100.0/24 to 10.4.200.0/24 dst_port in {9090}
```
````

### 3.3 Bước 2: Viết ca (người tạo), sheet "Cases"

Viết **ít nhất 60 ca khác nhau**. Mỗi ca là một alert:

| Cột | Ý nghĩa | Ví dụ |
|---|---|---|
| `case_id` | đã có sẵn (C001…) | C001 |
| `case_type` | loại ca, tự đặt | `new-sig`, `paraphrase`, `exception`, `correlation`, `conflict`, `missing`, `old-sig` |
| `sid` | SID của alert (được dùng SID không có trong KB để thử ca "signature lạ") | 9100001 |
| `severity` | 1–4 | 2 |
| `src_ip`, `dst_ip`, `dst_port` | địa chỉ thật trong các zone; xem sheet *Zones (V0)* | 10.2.100.10, 10.4.200.10, 9090 |
| `prior_alerts_10min` | số alert trước đó của nguồn trong 10 phút | 0 |
| `other_targets` | số đích khác nguồn đã bị alert | 0 |
| `other_ports_same_dst` | trên cùng đích đã có alert port khác chưa (0/1) | 0 |

Yêu cầu về độ phủ:
- có đủ 3 loại kết quả (nên chặn, chỉ log, không quyết được);
- có ca trên cặp DENY và trên cặp ALLOW;
- có ca nguồn protected (vd 10.2.50.10) và ca SID lạ;
- mỗi loại thay đổi ở bước 1 có ít nhất 5 ca;
- không có hai ca trùng hệt nhau.

### 3.4 Bước 3: Gán nhãn (A và B, độc lập)

Mỗi người chỉ đọc **KB V5** và các cột mô tả ca, rồi điền cột của mình:

| Cột | Điền |
|---|---|
| `label_A` / `label_B` | `DROP`, `log_only` hoặc `abstain` |
| `scope_A` / `scope_B` | `flow` / `pair` / `host`, nếu KB xác định được; nếu không thì để trống |
| `ttl_A` / `ttl_B` | số giây, nếu KB xác định được |
| `citation_A` / `citation_B` | chỗ trong KB làm căn cứ, vd `sids.md SID 9100001` |

Nguyên tắc:
- `abstain` nghĩa là **KB không đủ** để quyết. "Không rõ" **không** có nghĩa là vô hại (`log_only`).
- Gán theo những gì KB nói, không theo cảm nhận cá nhân về an ninh.
- Không xem nhãn của người kia.

Ví dụ (ca bịa):

| case_id | sid | severity | src_ip | dst_ip | dst_port | prior | label_A | scope_A | ttl_A | citation_A |
|---|---|---|---|---|---|---|---|---|---|---|
| C001 | 9100001 | 2 | 10.2.100.10 | 10.4.200.10 | 9090 | 0 | DROP | | | sids.md SID 9100001 |
| C002 | 9100001 | 2 | 10.2.50.10 | 10.4.200.10 | 9090 | 0 | log_only | | | invariants.md never_block |

### 3.5 Bước 4: Hoà giải

1. A và B cùng xem các dòng mà hai nhãn khác nhau.
2. Thống nhất kết quả, điền vào các cột `label_adjudicated`, `scope_adjudicated`, `ttl_adjudicated`, `citation_adjudicated`. Dòng nào hai người đã giống nhau thì chép sang.
3. Với mọi dòng từng khác nhau, ghi lý do vào `adjudication_note`.

### 3.6 Bước 5: Đóng băng

Người điều phối chạy:
```
python experiments/carve_human/check_e02.py e02_V5_cases.xlsx --kb <thư mục kb_v5> --freeze
```
Script kiểm tra định dạng, tính độ đồng thuận giữa A và B (Cohen's kappa), và ghi mã hash của KB V5 và của nhãn.

**Sau bước này không được sửa KB V5 hay nhãn nữa.** Mọi thay đổi sẽ bị script phát hiện và từ chối. Chỉ sau khi đóng băng, CARVE mới được chạy trên V5.

### 3.7 Nộp lại

- Thư mục `kb_v5/`.
- File `e02_V5_cases.xlsx` đã điền đủ các sheet *Thông tin*, *Thay đổi V5* và *Cases*.

---

## 4. Liên hệ

Câu hỏi về định dạng hoặc file gửi cho người điều phối. Người điều phối **không** trả lời câu hỏi về "đáp án", vì việc đó làm mất tính độc lập.
