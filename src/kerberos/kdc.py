"""Key Distribution Center = Authentication Server (AS) + Ticket Granting Server (TGS)."""
from .clock import Clock
from .crypto import decrypt, encrypt, random_key, string_to_key
from .errors import KerberosError

MAX_SKEW = 300            # 5 phút, giống mặc định của Kerberos
TGT_LIFETIME = 10 * 3600  # 10 giờ
SERVICE_TICKET_LIFETIME = 3600


class KDC:
    def __init__(self, realm: str, clock: Clock | None = None):
        self.realm = realm
        self.clock = clock or Clock()
        self.tgs_name = f"krbtgt/{realm}"
        self._keys: dict[str, bytes] = {self.tgs_name: random_key()}
        self._replay: set[tuple] = set()

    # ---- quản trị principal ----
    def add_user(self, name: str, password: str) -> None:
        self._keys[name] = string_to_key(password, name, self.realm)

    def add_service(self, name: str) -> bytes:
        """Đăng ký dịch vụ, trả về khoá dài hạn (keytab) để nạp cho dịch vụ."""
        key = random_key()
        self._keys[name] = key
        return key

    # ---- Bước 1-2: AS_REQ / AS_REP ----
    def as_req(self, client: str, nonce: int) -> dict:
        if client not in self._keys or client == self.tgs_name:
            raise KerberosError("KDC_ERR_C_PRINCIPAL_UNKNOWN", client)
        now = self.clock.now()
        end = now + TGT_LIFETIME
        k_c_tgs = random_key()
        tgt = encrypt(self._keys[self.tgs_name],
                      {"client": client, "session_key": k_c_tgs.decode(), "authtime": now, "endtime": end})
        enc_part = encrypt(self._keys[client],
                           {"session_key": k_c_tgs.decode(), "nonce": nonce,
                            "server": self.tgs_name, "endtime": end})
        return {"client": client, "tgt": tgt, "enc_part": enc_part}

    # ---- Bước 3-4: TGS_REQ / TGS_REP ----
    def tgs_req(self, service: str, tgt: bytes, authenticator: bytes, nonce: int) -> dict:
        if service not in self._keys or service == self.tgs_name:
            raise KerberosError("KDC_ERR_S_PRINCIPAL_UNKNOWN", service)
        t = decrypt(self._keys[self.tgs_name], tgt)
        now = self.clock.now()
        if now > t["endtime"]:
            raise KerberosError("KRB_AP_ERR_TKT_EXPIRED", "TGT đã hết hạn")
        k_c_tgs = t["session_key"].encode()
        auth = decrypt(k_c_tgs, authenticator)
        if auth["client"] != t["client"]:
            raise KerberosError("KRB_AP_ERR_BADMATCH", "authenticator không khớp TGT")
        self._check_fresh(auth, now)

        end = min(now + SERVICE_TICKET_LIFETIME, t["endtime"])
        k_c_s = random_key()
        ticket = encrypt(self._keys[service],
                         {"client": t["client"], "session_key": k_c_s.decode(),
                          "authtime": t["authtime"], "endtime": end})
        enc_part = encrypt(k_c_tgs,
                           {"session_key": k_c_s.decode(), "nonce": nonce,
                            "server": service, "endtime": end})
        return {"ticket": ticket, "enc_part": enc_part}

    def _check_fresh(self, auth: dict, now: float) -> None:
        if abs(now - auth["timestamp"]) > MAX_SKEW:
            raise KerberosError("KRB_AP_ERR_SKEW", "đồng hồ lệch quá 5 phút")
        tag = (auth["client"], auth["timestamp"], auth.get("nonce"))
        if tag in self._replay:
            raise KerberosError("KRB_AP_ERR_REPEAT", "authenticator bị phát lại (replay)")
        self._replay.add(tag)
