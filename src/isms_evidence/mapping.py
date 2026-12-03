"""점검 항목(check_id)과 ISMS-P 통제 항목의 매핑.

매핑은 코드가 아니라 controls/isms_p_mapping.csv 에 둔다.
보안 담당자가 엑셀로 열어 검토·수정할 수 있게 하기 위함이다.
"""
from __future__ import annotations

import csv
from dataclasses import dataclass
from pathlib import Path

from isms_evidence.models import Finding

DEFAULT_MAPPING = Path(__file__).resolve().parents[2] / "controls" / "isms_p_mapping.csv"


@dataclass(frozen=True)
class Control:
    check_id: str
    title: str
    isms_p_controls: list[str]
    frequency: str
    evidence_type: str
    severity: str
    remediation: str


def load_mapping(path: Path = DEFAULT_MAPPING) -> dict[str, Control]:
    with path.open(encoding="utf-8-sig", newline="") as f:
        rows = csv.DictReader(f)
        return {
            r["check_id"]: Control(
                check_id=r["check_id"],
                title=r["title"],
                isms_p_controls=[c.strip() for c in r["isms_p_controls"].split(";") if c.strip()],
                frequency=r["frequency"],
                evidence_type=r["evidence_type"],
                severity=r["severity"],
                remediation=r["remediation"],
            )
            for r in rows
        }


def enrich(findings: list[Finding], mapping: dict[str, Control]) -> list[Finding]:
    for f in findings:
        c = mapping.get(f.check_id)
        if c is None:
            raise KeyError(f"{f.check_id} 가 mapping.csv 에 없습니다")
        f.title, f.severity = c.title, c.severity
        f.isms_p_controls, f.remediation = list(c.isms_p_controls), c.remediation
    return findings
