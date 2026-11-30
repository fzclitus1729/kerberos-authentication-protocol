"""Chạy: python demo/run_demo.py  — luồng Kerberos đầy đủ + các kịch bản lỗi/tấn công."""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from kerberos import Client, Clock, KDC, KerberosError, Service  # noqa: E402
from kerberos.crypto import random_key  # noqa: E402


def setup():
    clock = Clock()
    kdc = KDC("HUST.EDU.VN", clock)
    kdc.add_user("alice", "mat-khau-dung")
    keytab = kdc.add_service("http/web.hust.edu.vn")
    return clock, kdc, Service("http/web.hust.edu.vn", keytab, clock)


def title(t):
    print(f"\n=== {t} ===")


def attempt(label, fn):
    try:
        print(f"  {label}: OK -> {fn()}")
    except KerberosError as e:
        print(f"  {label}: BỊ TỪ CHỐI -> {e}")


title("1. Luồng xác thực bình thường")
clock, kdc, web = setup()
alice = Client("alice", "mat-khau-dung", kdc)
alice.login(); print("  AS_REQ/AS_REP: nhận TGT + khoá phiên K_c,tgs")
alice.get_service_ticket(web.name); print("  TGS_REQ/TGS_REP: nhận service ticket")
print("  AP_REQ/AP_REP:", alice.access(web))

title("2. Sai mật khẩu")
clock, kdc, web = setup()
attempt("đăng nhập", lambda: Client("alice", "doan-mo", kdc).login())

title("3. Replay: kẻ nghe lén gửi lại authenticator đã bắt được")
clock, kdc, web = setup()
alice = Client("alice", "mat-khau-dung", kdc); alice.login(); alice.get_service_ticket(web.name)
ticket, auth = alice.build_ap_req(web.name)
attempt("gửi lần đầu (hợp lệ)", lambda: bool(web.ap_req(ticket, auth)))
attempt("kẻ tấn công phát lại", lambda: bool(web.ap_req(ticket, auth)))

title("4. Ticket hết hạn")
clock, kdc, web = setup()
alice = Client("alice", "mat-khau-dung", kdc); alice.login(); alice.get_service_ticket(web.name)
clock.advance(2 * 3600)
attempt("dùng service ticket sau 2 giờ", lambda: alice.access(web))

title("5. Lệch đồng hồ > 5 phút")
clock, kdc, web = setup()
alice = Client("alice", "mat-khau-dung", kdc, Clock(offset=600)); alice.login()
attempt("xin ticket dịch vụ", lambda: alice.get_service_ticket(web.name))

title("6. Dịch vụ giả mạo (không có K_s đúng)")
clock, kdc, web = setup()
alice = Client("alice", "mat-khau-dung", kdc); alice.login()
fake = Service(web.name, random_key(), clock)
attempt("truy cập dịch vụ giả", lambda: alice.access(fake))
