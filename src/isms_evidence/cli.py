"""실행 진입점.

  python -m isms_evidence scan                      # 실제 AWS 계정 점검 (기본 리전 ap-northeast-2)
  python -m isms_evidence scan --all-regions --hr-roster hr.csv
  python -m isms_evidence demo                      # AWS 없이 가상 데이터로 리포트 만들어 보기
"""
from __future__ import annotations

import argparse
import csv
import json
from datetime import datetime, timezone
from pathlib import Path

from isms_evidence.checks.iam import IAM_CHECKS, check_leavers, parse_credential_report
from isms_evidence.checks.network import check_open_security_groups
from isms_evidence.mapping import enrich, load_mapping
from isms_evidence.models import Finding, Status
from isms_evidence.report import write_package

FIXTURES = Path(__file__).resolve().parents[2] / "tests" / "fixtures"


def run_checks(cred_csv: str, groups: list[dict], roster: list[dict] | None, now: datetime,
               errors: list[Finding] | None = None) -> list[Finding]:
    rows = parse_credential_report(cred_csv)
    findings: list[Finding] = []
    for check in IAM_CHECKS:
        findings += check(rows, now)
    findings += check_leavers(rows, roster)
    if groups or not errors:  # 모든 리전이 막혔으면 '보안그룹 없음(PASS)'으로 잘못 판정하지 않는다
        findings += check_open_security_groups(groups)
    findings += errors or []
    return enrich(findings, load_mapping())


def _read_roster(path: str | None) -> list[dict] | None:
    if not path:
        return None
    with open(path, encoding="utf-8-sig", newline="") as f:
        return list(csv.DictReader(f))


def cmd_scan(args) -> int:
    import boto3  # demo 모드에서는 boto3 없이도 돌도록 여기서 import

    from isms_evidence import collectors

    session = boto3.Session(profile_name=args.profile, region_name=args.region)
    identity = collectors.caller_identity(session)
    regions = collectors.enabled_regions(session) if args.all_regions else [args.region]
    cred_csv = collectors.credential_report(session)
    groups, sg_errors = collectors.security_groups(session, regions)
    now = datetime.now(timezone.utc)
    errors = [Finding("NET-01", Status.ERROR, f"{region}/*", f"보안그룹 조회 실패 - {msg}")
              for region, msg in sg_errors.items()]
    findings = run_checks(cred_csv, groups, _read_roster(args.hr_roster), now, errors)
    raw = {"credential_report.csv": cred_csv,
           "security_groups.json": json.dumps(groups, ensure_ascii=False, indent=2, default=str)}
    return _finish(args, raw, findings, identity, now)


def cmd_demo(args) -> int:
    now = datetime(2026, 12, 3, 12, 0, tzinfo=timezone.utc)  # 가상 데이터 기준일 고정
    cred_csv = (FIXTURES / "credential_report.csv").read_text(encoding="utf-8")
    groups = json.loads((FIXTURES / "security_groups.json").read_text(encoding="utf-8"))
    roster = _read_roster(str(FIXTURES / "hr_roster.csv"))
    identity = {"Account": "123456789012", "Arn": "arn:aws:iam::123456789012:user/demo-auditor"}
    findings = run_checks(cred_csv, groups, roster, now)
    raw = {"credential_report.csv": cred_csv, "security_groups.json": json.dumps(groups, indent=2)}
    return _finish(args, raw, findings, identity, now)


def _finish(args, raw, findings, identity, now) -> int:
    folder = write_package(Path(args.out), raw, findings, identity, now, mask=not args.no_mask)
    fails = sum(f.status == Status.FAIL for f in findings)
    print(f"증적 패키지: {folder}")
    print(f"취약 {fails}건 / 전체 {len(findings)}건 → {folder / 'report.md'}")
    # CI에서 쓸 때: --fail-on-findings 를 주면 취약 항목이 있을 때 종료 코드 1
    return 1 if (args.fail_on_findings and fails) else 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="isms_evidence", description="AWS ISMS-P 정기점검 증적 자동화")
    sub = p.add_subparsers(dest="cmd", required=True)
    for name in ("scan", "demo"):
        s = sub.add_parser(name)
        s.add_argument("--out", default="evidence", help="증적 패키지 저장 폴더")
        s.add_argument("--no-mask", action="store_true", help="계정 ID 마스킹 끄기 (사내 제출용)")
        s.add_argument("--fail-on-findings", action="store_true")
    scan = sub.choices["scan"]
    scan.add_argument("--profile", default=None)
    scan.add_argument("--region", default="ap-northeast-2")
    scan.add_argument("--all-regions", action="store_true")
    scan.add_argument("--hr-roster", default=None, help="인사 명단 CSV (iam_user, employee_status, dept)")
    args = p.parse_args(argv)
    return cmd_scan(args) if args.cmd == "scan" else cmd_demo(args)
