import time


class Clock:
    """Đồng hồ có thể chỉnh được để demo/test các tình huống hết hạn, lệch giờ."""

    def __init__(self, offset: float = 0.0):
        self.offset = offset

    def now(self) -> float:
        return time.time() + self.offset

    def advance(self, seconds: float) -> None:
        self.offset += seconds
