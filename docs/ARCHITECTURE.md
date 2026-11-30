# Kiến trúc mô phỏng

## Module

| File | Vai trò |
|---|---|
| `src/kerberos/kdc.py` | `KDC`: `as_req` (bước 1-2), `tgs_req` (bước 3-4), kho khoá principal, replay cache |
| `src/kerberos/client.py` | `Client`: `login`, `get_service_ticket`, `access` |
| `src/kerberos/service.py` | `Service`: `ap_req` kiểm tra ticket và authenticator, trả AP_REP |
| `src/kerberos/crypto.py` | `string_to_key` (PBKDF2), `encrypt`/`decrypt` (Fernet), `random_key` |
| `src/kerberos/clock.py` | Đồng hồ chỉnh được để mô phỏng hết hạn và lệch giờ |
| `src/kerberos/errors.py` | `KerberosError` với mã lỗi dạng KRB_AP_ERR_* |

## Quyết định thiết kế
- Các thành phần gọi hàm trực tiếp thay vì qua socket để tập trung vào logic giao thức; có thể mở rộng thành TCP/HTTP sau.
- Thông điệp là `dict` JSON được mã hoá; không dùng ASN.1/DER như RFC 4120.
- Fernet cung cấp mã hoá có xác thực nên việc sửa ticket bị phát hiện ngay (`KRB_AP_ERR_BAD_INTEGRITY`).
- `Clock` được tiêm vào mọi thành phần để test tất định.

## Hướng mở rộng
Pre-authentication (PA-ENC-TIMESTAMP), truyền thông qua socket, renewable ticket, cross-realm, lab thật với MIT Kerberos (`krb5-kdc`, `kinit`, `klist`) trên Docker.
