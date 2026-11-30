# Tìm hiểu giao thức xác thực Kerberos

Đồ án môn *An toàn thông tin*. Repo gồm báo cáo lý thuyết, mô phỏng giao thức Kerberos v5 (rút gọn) bằng Python, các kịch bản tấn công/lỗi và bộ kiểm thử.

## Nội dung

- **Lý thuyết:** vai trò các thành phần (Client, KDC gồm AS và TGS, Service), TGT, service ticket, authenticator, khoá phiên.
- **Mô phỏng:** đầy đủ 6 bước trao đổi `AS_REQ/REP`, `TGS_REQ/REP`, `AP_REQ/REP` kèm xác thực hai chiều (mutual authentication).
- **Kịch bản bảo mật:** sai mật khẩu, replay, ticket hết hạn, lệch đồng hồ, dịch vụ giả mạo, ticket bị sửa.
- **Kiểm thử tự động:** 8 test bằng `pytest`.

## Luồng Kerberos

```
Client                      KDC (AS + TGS)                 Service
  |-- 1. AS_REQ (user) -------->|                             |
  |<- 2. AS_REP: TGT + K_c,tgs -|   (mã hoá bằng khoá user)   |
  |-- 3. TGS_REQ: TGT + Auth -->|                             |
  |<- 4. TGS_REP: Ticket + K_c,s|                             |
  |-- 5. AP_REQ: Ticket + Auth ---------------------------->  |
  |<- 6. AP_REP: timestamp+1 ------------------------------   |
```

Chi tiết: [docs/GIAO_THUC_KERBEROS.md](docs/GIAO_THUC_KERBEROS.md), kiến trúc mã nguồn: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Công nghệ

| Thành phần | Công nghệ |
|---|---|
| Ngôn ngữ | Python 3.10+ |
| Mật mã | `cryptography` (Fernet: AES-128-CBC + HMAC-SHA256), PBKDF2-HMAC-SHA256 |
| Kiểm thử | pytest |

## Bắt đầu

```bash
git clone https://github.com/<ORG_OR_USER>/<REPO_NAME>.git
cd <REPO_NAME>
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

Chạy demo (luồng bình thường và các kịch bản tấn công):

```bash
python demo/run_demo.py
```

Chạy kiểm thử:

```bash
pytest -q
```

## Cấu trúc thư mục

```
.
├── README.md
├── requirements.txt
├── docs/
│   ├── GIAO_THUC_KERBEROS.md   # nội dung lý thuyết cho báo cáo
│   ├── ARCHITECTURE.md         # thiết kế mô phỏng
│   └── HUONG_DAN_NHOM.md       # phân công, quy ước làm việc nhóm
├── src/kerberos/               # kdc.py, client.py, service.py, crypto.py, ...
├── demo/run_demo.py
└── tests/test_kerberos.py
```

## Giới hạn của bản mô phỏng

Đây là mô hình học tập, không dùng cho hệ thống thật. Khác với Kerberos v5 chuẩn (RFC 4120): không có mạng thật (các thành phần gọi hàm trực tiếp), mã hoá dùng Fernet thay vì AES-CTS-HMAC-SHA1/SHA2, thiếu pre-authentication, cross-realm, ticket renewable/forwardable và PAC.

## Thành viên nhóm

| Họ tên | MSSV | Nhiệm vụ |
|---|---|---|
| ... | ... | ... |

## Tài liệu tham khảo

- RFC 4120 - The Kerberos Network Authentication Service (V5)
- RFC 8009 - AES Encryption with HMAC-SHA2 for Kerberos 5
- Neuman & Ts'o, *Kerberos: An Authentication Service for Computer Networks*, IEEE Communications, 1994
- MIT Kerberos Documentation: https://web.mit.edu/kerberos/
