# Giao thức xác thực Kerberos

## 1. Giới thiệu
Kerberos là giao thức xác thực mạng dựa trên **ticket** và **mật mã khoá đối xứng**, do MIT phát triển (Project Athena, thập niên 1980). Phiên bản hiện dùng là Kerberos v5 (RFC 4120). Giao thức cho phép Client chứng minh danh tính với Service qua mạng không tin cậy mà **không gửi mật khẩu** và hỗ trợ **Single Sign-On**. Kerberos là nền tảng xác thực của Active Directory (Windows), và cũng được dùng trong Hadoop, NFS, SSH (GSSAPI)...

Tên gọi lấy từ Cerberus, con chó ba đầu canh cổng địa ngục trong thần thoại Hy Lạp, tượng trưng cho ba bên: Client, Server và KDC.

## 2. Thành phần

| Thành phần | Vai trò |
|---|---|
| Client | Người dùng/máy cần truy cập dịch vụ |
| KDC (Key Distribution Center) | Bên thứ ba tin cậy, giữ khoá dài hạn của mọi principal |
| AS (Authentication Server) | Thuộc KDC, cấp TGT sau khi xác thực ban đầu |
| TGS (Ticket Granting Server) | Thuộc KDC, đổi TGT lấy service ticket |
| Service | Dịch vụ đích (web, file server, ...) |
| Realm | Miền quản trị, ví dụ `HUST.EDU.VN` |
| Principal | Định danh duy nhất: `user@REALM`, `http/host@REALM` |

Khái niệm chính:
- **TGT (Ticket Granting Ticket):** vé dùng để xin các vé dịch vụ, mã hoá bằng khoá của TGS nên Client không đọc được.
- **Service ticket:** vé truy cập một dịch vụ cụ thể, mã hoá bằng khoá dài hạn của dịch vụ.
- **Session key:** khoá tạm do KDC sinh ra, chia sẻ giữa hai bên cho một phiên.
- **Authenticator:** `{client, timestamp}` mã hoá bằng session key, chứng minh Client sở hữu session key và chống replay.
- **Nonce:** số ngẫu nhiên gắn yêu cầu với phản hồi.

## 3. Luồng 6 bước

**Bước 1 - AS_REQ:** Client gửi tên mình, tên TGS và nonce tới AS (dạng rõ, không kèm mật khẩu).

**Bước 2 - AS_REP:** AS trả về
- `{K_c,tgs, nonce, thời hạn}` mã hoá bằng **K_c** (khoá sinh từ mật khẩu user): chỉ đúng user mới giải mã được.
- `TGT = {client, K_c,tgs, thời hạn}` mã hoá bằng **K_tgs**.

Client nhập mật khẩu, sinh K_c, giải mã lấy K_c,tgs rồi xoá K_c. Sai mật khẩu thì không giải mã được.

**Bước 3 - TGS_REQ:** Client gửi tên dịch vụ, TGT, nonce và `Authenticator = {client, timestamp}_K_c,tgs`.

**Bước 4 - TGS_REP:** TGS giải mã TGT, kiểm tra authenticator (khớp client, thời gian, chưa dùng), rồi trả
- `{K_c,s, nonce, thời hạn}` mã hoá bằng K_c,tgs.
- `Ticket_s = {client, K_c,s, thời hạn}` mã hoá bằng **K_s**.

**Bước 5 - AP_REQ:** Client gửi `Ticket_s` và `Authenticator = {client, timestamp}_K_c,s` tới Service.

**Bước 6 - AP_REP:** Service giải mã ticket bằng K_s, kiểm tra authenticator, trả `{timestamp + 1}_K_c,s`. Client kiểm tra để chắc chắn Service là thật (**xác thực lẫn nhau**).

Sau bước 2, mật khẩu không cần nhập lại cho đến khi TGT hết hạn: đây là SSO.

## 4. Cơ chế bảo mật

| Mối đe doạ | Cách Kerberos chống |
|---|---|
| Nghe lén mật khẩu | Mật khẩu không bao giờ truyền; chỉ truyền dữ liệu mã hoá |
| Replay | Authenticator có timestamp, dung sai (mặc định 5 phút), server giữ replay cache |
| Giả mạo server | Xác thực hai chiều qua AP_REP |
| Giả mạo ticket | Ticket mã hoá bằng khoá mà Client không biết |
| Ticket bị đánh cắp dùng lâu dài | Ticket có thời hạn (TGT thường 10 giờ) |

## 5. Điểm yếu và hạn chế
- **KDC là điểm tập trung (single point of failure / of trust):** KDC bị chiếm thì toàn realm bị ảnh hưởng (ví dụ Golden Ticket khi lộ khoá `krbtgt`). Cần KDC dự phòng.
- **Phụ thuộc đồng bộ thời gian:** lệch quá dung sai thì xác thực thất bại; cần NTP.
- **Tấn công đoán mật khẩu offline:** nếu không bật pre-authentication, kẻ tấn công xin AS_REP rồi thử mật khẩu offline (AS-REP roasting); service ticket của tài khoản dịch vụ mật khẩu yếu cũng bị đoán offline (Kerberoasting). Biện pháp: bật pre-authentication, mật khẩu mạnh/dài cho tài khoản dịch vụ, dùng AES thay RC4, giám sát log.
- **Pass-the-Ticket:** ticket đánh cắp từ bộ nhớ máy bị xâm nhập vẫn dùng được trong thời hạn.
- **Không bảo vệ dữ liệu sau xác thực** trừ khi dùng thêm KRB_PRIV/KRB_SAFE hoặc TLS.

## 6. So sánh nhanh

| Tiêu chí | Kerberos | OAuth2/OIDC | NTLM |
|---|---|---|---|
| Mật mã | Đối xứng | Token (JWT, TLS) | Challenge-response |
| Bên thứ ba tin cậy | KDC | Authorization Server | Domain Controller |
| SSO | Có | Có | Hạn chế |
| Xác thực hai chiều | Có | Phụ thuộc triển khai | Không |
| Phạm vi điển hình | Mạng nội bộ/doanh nghiệp | Web/API/Internet | Hệ thống cũ |

## 7. Khác biệt giữa mô phỏng và Kerberos thật
Xem mục "Giới hạn của bản mô phỏng" trong README.
