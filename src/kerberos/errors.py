class KerberosError(Exception):
    """Lỗi chung của giao thức; `code` mô phỏng mã lỗi KRB_ERROR."""

    def __init__(self, code: str, message: str = ""):
        super().__init__(f"{code}: {message}" if message else code)
        self.code = code
