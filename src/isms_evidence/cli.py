"""실행 진입점.

  python -m isms_evidence scan                      # 실제 AWS 계정 점검 (리전: AWS_REGION 또는 ap-northeast-2)
  python -m isms_evidence scan --all-regions --hr-roster lab/hr_roster.csv
  python -m isms_evidence scan --upload s3://<증적 버킷>/scans   # 증적을 S3 에도 보관
  python -m isms_evidence demo                      # AWS 없이 가상 데이터로 리포트 만들어 보기
"""
from __future__ import annotations

import argparse
import csv
import json
import os
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path

from isms_evidence.checks.account import (
    check_admin_direct,
    check_cloudtrail,
    check_password_policy,
    check_report_freshness,
)
from isms_evidence.checks.iam import IAM_CHECKS, check_leavers, parse_credential_report
from isms_evidence.checks.network import check_open_security_groups
from isms_evidence.checks.s3 import check_s3
from isms_evidence.mapping import enrich, load_mapping
from isms_evidence.models import Finding, Status
from isms_evidence.report import write_package

FIXTURES = Path(__file__).resolve().parents[2] / "tests" / "fixtures"


def run_checks(data: dict, roster: list[dict] | None, now: datetime,
               errors: list[Finding] | None = None) -> list[Finding]:
    """data 키: credential_report(csv 문자열), credential_report_generated(datetime, 선택),
    security_groups, users, password_policy, trails, s3_buckets, s3_account_pab.

    수집에 실패한 항목은 data 에 넣지 않고 errors 로 넘긴다. 그러면 그 점검은
    PASS 로 잘못 판정되지 않고 '점검 불가(ERROR)'로만 남는다.
    """
    errors = errors or []
    failed = {e.check_id for e in errors}
    findings: list[Finding] = []

    rows = parse_credential_report(data["credential_report"])
    for check in IAM_CHECKS:
        findings += check(rows, now)
    findings += check_leavers(rows, roster)

    if "users" in data:
        findings += check_admin_direct(data["users"])
        findings += check_report_freshness([r["user"] for r in rows], [u["UserName"] for u in data["users"]],
                                           data.get("credential_report_generated"), now)
    if "password_policy" in data:
        findings += check_password_policy(data["password_policy"])
    if "trails" in data:
        findings += check_cloudtrail(data["trails"])
    if "s3_buckets" in data:
        findings += check_s3(data["s3_buckets"], data.get("s3_account_pab"))
    if data.get("security_groups") or "NET-01" not in failed:
        findings += check_open_security_groups(data.get("security_groups", []))

    return enrich(findings + errors, load_mapping())


def group_region_errors(check_id: str, region_errors: dict[str, str]) -> list[Finding]:
    """같은 사유로 막힌 리전은 한 줄로 묶는다 (16줄 반복 대신 'SCP 명시적 거부: 16개 리전')."""
    by_reason: dict[str, list[str]] = defaultdict(list)
    for region, reason in region_errors.items():
        by_reason[reason].append(region)
    return [Finding(check_id, Status.ERROR, f"{len(regions)}개 리전",
                    f"조회 불가 - {reason} ({', '.join(sorted(regions))})")
            for reason, regions in by_reason.items()]


def _read_roster(path: str | None) -> list[dict] | None:
    if not path:
        return None
    with open(path, encoding="utf-8-sig", newline="") as f:
        return list(csv.DictReader(f))


def cmd_scan(args) -> int:
    import boto3  # demo 모드에서는 boto3 없이도 돌도록 여기서 import
    from botocore.exceptions import ClientError

    from isms_evidence import collectors

    region = args.region or os.environ.get("AWS_REGION") or "ap-northeast-2"
    session = boto3.Session(profile_name=args.profile, region_name=region)
    identity = collectors.caller_identity(session)
    regions = collectors.enabled_regions(session) if args.all_regions else [region]

    report_csv, report_generated = collectors.credential_report(session)
    data: dict = {"credential_report": report_csv, "credential_report_generated": report_generated}
    errors: list[Finding] = []
    raw_errors: dict[str, str] = {}

    for key, check_id, fn in [
        ("users", "IAM-07", lambda: collectors.users_with_policies(session)),
        ("password_policy", "IAM-08", lambda: collectors.password_policy(session)),
        ("trails", "LOG-01", lambda: collectors.trails(session, region)),
    ]:
        try:
            data[key] = fn()
        except ClientError as e:
            errors.append(Finding(check_id, Status.ERROR, "account", f"조회 불가 - {collectors.short_error(e)}"))
            raw_errors[key] = str(e)

    try:
        data["s3_account_pab"] = collectors.s3_account_public_access_block(session, identity["Account"])
        data["s3_buckets"], s3_errors = collectors.s3_buckets(session)
        errors += [Finding("S3-02", Status.ERROR, name, f"조회 불가 - {msg}") for name, msg in s3_errors.items()]
        raw_errors.update({f"s3/{n}": m for n, m in s3_errors.items()})
    except ClientError as e:
        errors.append(Finding("S3-01", Status.ERROR, "account", f"조회 불가 - {collectors.short_error(e)}"))
        raw_errors["s3"] = str(e)

    data["security_groups"], sg_errors = collectors.security_groups(session, regions)
    errors += group_region_errors("NET-01", sg_errors)
    raw_errors.update({f"security_groups/{r}": m for r, m in sg_errors.items()})

    now = datetime.now(timezone.utc)
    findings = run_checks(data, _read_roster(args.hr_roster), now, errors)
    raw = {
        "credential_report.csv": data["credential_report"],
        "security_groups.json": json.dumps(data["security_groups"], ensure_ascii=False, indent=2, default=str),
        "iam_users.json": json.dumps(data.get("users"), ensure_ascii=False, indent=2, default=str),
        "password_policy.json": json.dumps(data.get("password_policy"), ensure_ascii=False, indent=2, default=str),
        "cloudtrail.json": json.dumps(data.get("trails"), ensure_ascii=False, indent=2, default=str),
        "s3_buckets.json": json.dumps(data.get("s3_buckets"), ensure_ascii=False, indent=2, default=str),
        "s3_account_public_access_block.json": json.dumps(data.get("s3_account_pab"), indent=2, default=str),
        "errors.json": json.dumps(raw_errors, ensure_ascii=False, indent=2),
    }
    upload = (lambda folder: collectors.upload_package(session, folder, args.upload)) if args.upload else None
    return _finish(args, raw, findings, identity, now, report_generated, upload)


def cmd_demo(args) -> int:
    now = datetime(2026, 12, 3, 12, 0, tzinfo=timezone.utc)  # 가상 데이터 기준일 고정
    data = {
        "credential_report": (FIXTURES / "credential_report.csv").read_text(encoding="utf-8"),
        "security_groups": json.loads((FIXTURES / "security_groups.json").read_text(encoding="utf-8")),
        "users": json.loads((FIXTURES / "iam_users.json").read_text(encoding="utf-8")),
        "password_policy": None,
        "trails": [],
        "credential_report_generated": now - timedelta(minutes=5),
        "s3_buckets": json.loads((FIXTURES / "s3_buckets.json").read_text(encoding="utf-8")),
        "s3_account_pab": None,
    }
    roster = _read_roster(str(FIXTURES / "hr_roster.csv"))
    identity = {"Account": "123456789012", "Arn": "arn:aws:iam::123456789012:user/demo-auditor"}
    findings = run_checks(data, roster, now)
    raw = {"credential_report.csv": data["credential_report"],
           "security_groups.json": json.dumps(data["security_groups"], indent=2)}
    return _finish(args, raw, findings, identity, now, data["credential_report_generated"])


def _finish(args, raw, findings, identity, now, report_generated=None, upload=None) -> int:
    folder = write_package(Path(args.out), raw, findings, identity, now, mask=not args.no_mask,
                           report_generated=report_generated)
    fails = sum(f.status == Status.FAIL for f in findings)
    print(f"증적 패키지: {folder}")
    if upload:
        dest, count = upload(folder)
        print(f"S3 보관: 파일 {count}개 → {dest}")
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
    scan.add_argument("--region", default=None, help="기본값: AWS_REGION 환경변수(CloudShell은 자동 설정)")
    scan.add_argument("--all-regions", action="store_true")
    scan.add_argument("--hr-roster", default=None, help="인사 명단 CSV (iam_user, employee_status, dept)")
    scan.add_argument("--upload", default=None, metavar="S3_URI",
                      help="증적 패키지를 올릴 S3 위치 (예: s3://my-evidence-bucket/scans)")
    args = p.parse_args(argv)
    return cmd_scan(args) if args.cmd == "scan" else cmd_demo(args)
