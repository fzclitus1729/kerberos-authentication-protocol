from .clock import Clock
from .crypto import decrypt, encrypt
from .errors import KerberosError
from .kdc import MAX_SKEW


class Service:
    def __init__(self, name: str, key: bytes, clock: Clock | None = None):
        self.name = name
        self._key = key  # khoá dài hạn K_s (keytab)
        self.clock = clock or Clock()
        self._replay: set[tuple] = set()

    def ap_req(self, ticket: bytes, authenticator: bytes) -> bytes:
        t = decrypt(self._key, ticket)
        now = self.clock.now()
        if now > t["endtime"]:
            raise KerberosError("KRB_AP_ERR_TKT_EXPIRED", "ticket dịch vụ đã hết hạn")
        k_c_s = t["session_key"].encode()
        auth = decrypt(k_c_s, authenticator)
        if auth["client"] != t["client"]:
            raise KerberosError("KRB_AP_ERR_BADMATCH", "authenticator không khớp ticket")
        if abs(now - auth["timestamp"]) > MAX_SKEW:
            raise KerberosError("KRB_AP_ERR_SKEW", "đồng hồ lệch quá 5 phút")
        tag = (auth["client"], auth["timestamp"], auth["nonce"])
        if tag in self._replay:
            raise KerberosError("KRB_AP_ERR_REPEAT", "authenticator bị phát lại (replay)")
        self._replay.add(tag)
        return encrypt(k_c_s, {"timestamp": auth["timestamp"] + 1})  # AP_REP

    def handle(self, client: str) -> str:
        return f"[{self.name}] Xin chào {client}, bạn đã được xác thực."
