import secrets

from .clock import Clock
from .crypto import decrypt, encrypt, string_to_key
from .errors import KerberosError
from .kdc import KDC


class Client:
    def __init__(self, name: str, password: str, kdc: KDC, clock: Clock | None = None):
        self.name = name
        self.kdc = kdc
        self.clock = clock or kdc.clock
        self._key = string_to_key(password, name, kdc.realm)  # K_c, chỉ giữ tạm
        self._tgt: bytes | None = None
        self._k_c_tgs: bytes | None = None
        self._cache: dict[str, tuple[bytes, bytes]] = {}  # service -> (ticket, K_c,s)

    def _authenticator(self, key: bytes) -> bytes:
        return encrypt(key, {"client": self.name, "timestamp": self.clock.now(),
                             "nonce": secrets.randbits(32)})

    # Bước 1-2
    def login(self) -> None:
        nonce = secrets.randbits(32)
        rep = self.kdc.as_req(self.name, nonce)
        data = decrypt(self._key, rep["enc_part"])  # sai mật khẩu -> lỗi tại đây
        if data["nonce"] != nonce:
            raise KerberosError("KRB_AP_ERR_MODIFIED", "nonce không khớp")
        self._tgt = rep["tgt"]
        self._k_c_tgs = data["session_key"].encode()
        self._key = b""  # xoá khoá dài hạn khỏi bộ nhớ sau khi đăng nhập

    # Bước 3-4
    def get_service_ticket(self, service: str) -> None:
        if self._tgt is None:
            raise KerberosError("NOT_LOGGED_IN", "cần login() trước")
        nonce = secrets.randbits(32)
        rep = self.kdc.tgs_req(service, self._tgt, self._authenticator(self._k_c_tgs), nonce)
        data = decrypt(self._k_c_tgs, rep["enc_part"])
        if data["nonce"] != nonce:
            raise KerberosError("KRB_AP_ERR_MODIFIED", "nonce không khớp")
        self._cache[service] = (rep["ticket"], data["session_key"].encode())

    # Bước 5-6
    def access(self, service) -> str:
        if service.name not in self._cache:
            self.get_service_ticket(service.name)
        ticket, k_c_s = self._cache[service.name]
        auth = self._authenticator(k_c_s)
        ts = decrypt(k_c_s, auth)["timestamp"]
        rep = service.ap_req(ticket, auth)
        if decrypt(k_c_s, rep)["timestamp"] != ts + 1:  # xác thực chiều ngược lại
            raise KerberosError("KRB_AP_ERR_MUT_FAIL", "máy chủ giả mạo")
        return service.handle(self.name)

    # Dùng cho demo tấn công
    def build_ap_req(self, service_name: str) -> tuple[bytes, bytes]:
        ticket, k_c_s = self._cache[service_name]
        return ticket, self._authenticator(k_c_s)
