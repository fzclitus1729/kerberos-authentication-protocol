# Hướng dẫn làm việc nhóm

## Phân công gợi ý
| Mảng | Nội dung |
|---|---|
| Lý thuyết | Viết/hoàn thiện `docs/GIAO_THUC_KERBEROS.md`, slide thuyết trình |
| Mô phỏng | Hoàn thiện `src/kerberos/`, bổ sung tính năng (pre-auth, socket) |
| Kiểm thử và tấn công | Viết thêm test, kịch bản demo trong `demo/` |
| Báo cáo | Tổng hợp, định dạng, tài liệu tham khảo |

## Quy ước Git
- Nhánh: `main` (ổn định), `feature/<tên>` cho từng việc.
- Commit rõ nghĩa, ví dụ `feat: thêm pre-authentication`, `docs: bổ sung mục Kerberoasting`.
- Mở Pull Request và có ít nhất một người review trước khi merge vào `main`.
- Chạy `pytest -q` trước khi push.
