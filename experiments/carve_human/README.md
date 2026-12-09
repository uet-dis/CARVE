# Việc cần người làm (E01, E02)

Các file Excel đã điền sẵn dữ kiện máy lấy được từ KB (ô xám). Người làm chỉ điền các ô vàng.
Hướng dẫn chi tiết nằm ở sheet "Hướng dẫn" của mỗi file.

| File | Ai làm | Ước lượng |
|---|---|---|
| `e01_V0.xlsx` | 1 người **không** viết CARVE, **không** dùng LLM đọc KB | 2–4 giờ (29 signature + 4 chính sách chung) |
| `e01_V1.xlsx` … `e01_V4.xlsx` | cùng người đó, bắt đầu từ bản V0 đã làm, chỉ sửa chỗ KB đổi | 20–60 phút mỗi file |
| `e02_V5_cases.xlsx` | 1 người tạo V5 và ≥60 ca; 2 người gán nhãn độc lập rồi hoà giải | 1–2 ngày công tổng |

Sau khi nhận lại file (chạy trong `intelligence-layer/`, cần `pip install openpyxl`):

```bash
# E01
.venv/bin/python ../experiments/carve_human/convert_e01.py ../experiments/carve_human/e01_V0.xlsx --run
.venv/bin/python ../experiments/carve_human/convert_e01.py ../experiments/carve_human/e01_V1.xlsx --base ../experiments/carve_human/e01_V0.json --run
# E02
.venv/bin/python ../experiments/carve_e02/check_e02.py ../experiments/carve_e02/e02_V5_cases.xlsx --kb <V5 dir> --freeze
```

`convert_e01.py` chuyển sang schema của `carve_offline_checks.py`, đếm số trường đã sửa so với V0, rồi chạy verifier và grader của CARVE.
`check_e02.py` kiểm tra định dạng, tính Cohen kappa giữa A và B, và đóng băng KB V5 cùng nhãn bằng hash. Sau khi đóng băng, mọi thay đổi đều bị từ chối.

E02 is maintained in [carve_e02](../carve_e02/README.md); the workbook in that directory is the canonical template.
