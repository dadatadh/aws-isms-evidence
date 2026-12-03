from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum


class Status(str, Enum):
    PASS = "PASS"
    FAIL = "FAIL"
    WARN = "WARN"  # 판단에 사람 확인이 필요한 경우 (예: 소유자 미확인 계정)
    ERROR = "ERROR"  # 권한 부족 등으로 점검 자체를 못 한 경우


@dataclass
class Finding:
    check_id: str
    status: Status
    resource: str
    detail: str
    # 아래 항목은 mapping.csv 에서 채운다
    title: str = ""
    severity: str = ""
    isms_p_controls: list[str] = field(default_factory=list)
    remediation: str = ""

    def to_dict(self) -> dict:
        d = asdict(self)
        d["status"] = self.status.value
        return d
