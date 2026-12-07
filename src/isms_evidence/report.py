"""증적 패키지 만들기.

evidence/<점검일시>/
  raw/credential_report.csv      ← AWS가 준 원본 그대로
  raw/security_groups.json
  findings.json                  ← 점검 결과 (기계용)
  report.md                      ← ISMS-P 통제 항목별 요약 (사람용)
  manifest.json                  ← 수집 일시·수집 주체·파일별 SHA-256

원본과 해시를 같이 남기는 이유: 심사원이 '이 결과가 언제, 누가, 무엇에서 뽑은 것이고
나중에 고치지 않았는가'를 물을 때 답할 수 있게 하기 위해서다.
"""
from __future__ import annotations

import hashlib
import json
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path

from isms_evidence import __version__
from isms_evidence.models import Finding, Status

KST = timezone(timedelta(hours=9))
ICON = {Status.PASS: "✅", Status.FAIL: "❌", Status.WARN: "⚠️", Status.ERROR: "⛔"}


def mask_account(text: str, account_id: str) -> str:
    return text.replace(account_id, account_id[:4] + "****" + account_id[-2:]) if account_id else text


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def write_package(out_root: Path, raw: dict[str, str], findings: list[Finding],
                  identity: dict, collected_at: datetime, mask: bool = True,
                  report_generated: datetime | None = None) -> Path:
    folder = out_root / collected_at.astimezone(KST).strftime("%Y%m%d-%H%M%S")
    (folder / "raw").mkdir(parents=True, exist_ok=True)
    acct = identity.get("Account", "")

    def m(s: str) -> str:
        return mask_account(s, acct) if mask else s

    for name, content in raw.items():
        (folder / "raw" / name).write_text(m(content), encoding="utf-8")
    (folder / "findings.json").write_text(
        m(json.dumps([f.to_dict() for f in findings], ensure_ascii=False, indent=2)), encoding="utf-8")
    md = render_markdown(findings, identity, collected_at, report_generated)
    (folder / "report.md").write_text(m(md), encoding="utf-8")

    files = sorted(p for p in folder.rglob("*") if p.is_file())
    manifest = {
        "tool": f"aws-isms-evidence {__version__}",
        "collected_at_utc": collected_at.astimezone(timezone.utc).isoformat(),
        "collected_at_kst": collected_at.astimezone(KST).isoformat(),
        "credential_report_generated_utc": (report_generated.astimezone(timezone.utc).isoformat()
                                            if report_generated else None),
        "collected_by": m(identity.get("Arn", "")),
        "account": m(acct),
        "files": {str(p.relative_to(folder)): _sha256(p) for p in files},
    }
    (folder / "manifest.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")
    return folder


def _kst(t: datetime | None) -> str:
    return f"{t.astimezone(KST):%Y-%m-%d %H:%M} (KST)" if t else "-"


def render_markdown(findings: list[Finding], identity: dict, collected_at: datetime,
                    report_generated: datetime | None = None) -> str:
    by_control: dict[str, list[Finding]] = defaultdict(list)
    for f in findings:
        for c in f.isms_p_controls:
            by_control[c].append(f)

    total = len(findings)
    counts = {s: sum(1 for f in findings if f.status == s) for s in Status}
    lines = [
        "# AWS 정기점검 증적 리포트",
        "",
        f"- 점검 일시: {collected_at.astimezone(KST):%Y-%m-%d %H:%M} (KST)",
        f"- 대상 계정: {identity.get('Account', '-')}",
        f"- 수집 주체: {identity.get('Arn', '-')}",
        f"- Credential Report 생성: {_kst(report_generated)} (최대 4시간 캐시되는 보고서)",
        (f"- 결과: 전체 {total}건 · 양호 {counts[Status.PASS]} · 취약 {counts[Status.FAIL]}"
         f" · 확인 필요 {counts[Status.WARN]} · 점검 불가 {counts[Status.ERROR]}"),
        "",
        "## ISMS-P 통제 항목별 요약",
        "",
        "| 통제 항목 | 점검 항목 | 양호 | 취약 | 확인 필요 | 판정 |",
        "|---|---|---|---|---|---|",
    ]
    def control_no(c: str) -> tuple:  # "2.10.2 ..." 가 "2.5.1 ..." 뒤에 오도록 숫자로 정렬
        return tuple(int(x) for x in c.split()[0].split(".") if x.isdigit())

    for control in sorted(by_control, key=control_no):
        fs = by_control[control]
        ids = ", ".join(sorted({f.check_id for f in fs}))
        p = sum(f.status == Status.PASS for f in fs)
        x = sum(f.status == Status.FAIL for f in fs)
        w = sum(f.status in (Status.WARN, Status.ERROR) for f in fs)
        verdict = "취약" if x else ("확인 필요" if w else "양호")
        lines.append(f"| {control} | {ids} | {p} | {x} | {w} | {verdict} |")

    lines += ["", "## 조치가 필요한 항목", ""]
    issues = [f for f in findings if f.status != Status.PASS]
    if not issues:
        lines.append("없음")
    else:
        lines += ["| 상태 | 위험도 | 점검 항목 | 대상 | 내용 | 조치 방법 |", "|---|---|---|---|---|---|"]
        order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
        for f in sorted(issues, key=lambda f: (order.get(f.severity, 9), f.check_id)):
            lines.append(f"| {ICON[f.status]} {f.status.value} | {f.severity} | {f.check_id} {f.title} | "
                         f"`{f.resource}` | {f.detail} | {f.remediation} |")

    lines += ["", "## 전체 결과", "", "| 상태 | 점검 항목 | 대상 | 내용 |", "|---|---|---|---|"]
    for f in sorted(findings, key=lambda f: f.check_id):
        lines.append(f"| {ICON[f.status]} | {f.check_id} | `{f.resource}` | {f.detail} |")
    lines += ["", "> 원본 데이터와 파일별 SHA-256 해시는 같은 폴더의 `raw/`, `manifest.json`에 있습니다.", ""]
    return "\n".join(lines)
