import csv
import json
from datetime import datetime, timezone
from pathlib import Path

from isms_evidence.checks import iam
from isms_evidence.checks.network import check_open_security_groups
from isms_evidence.models import Status

FX = Path(__file__).parent / "fixtures"
NOW = datetime(2026, 12, 3, 12, 0, tzinfo=timezone.utc)
ROWS = iam.parse_credential_report((FX / "credential_report.csv").read_text(encoding="utf-8"))


def status_of(findings, resource):
    return next(f.status for f in findings if f.resource == resource)


def test_root_mfa_pass():
    assert iam.check_root_mfa(ROWS, NOW)[0].status == Status.PASS


def test_root_mfa_fail_when_disabled():
    rows = [dict(r) for r in ROWS]
    rows[0]["mfa_active"] = "false"
    assert iam.check_root_mfa(rows, NOW)[0].status == Status.FAIL


def test_root_without_password_is_pass():
    """루트 비밀번호가 없는(중앙 관리) 계정은 MFA 가 없어도 취약이 아니다. 실제 계정 결과로 확인한 사례."""
    rows = [dict(r) for r in ROWS]
    rows[0]["password_enabled"] = "false"
    rows[0]["mfa_active"] = "false"
    f = iam.check_root_mfa(rows, NOW)[0]
    assert f.status == Status.PASS
    assert "중앙 관리" in f.detail


def test_root_access_key_detected():
    rows = [dict(r) for r in ROWS]
    rows[0]["access_key_1_active"] = "true"
    assert iam.check_root_access_keys(rows, NOW)[0].status == Status.FAIL


def test_console_user_without_mfa():
    f = iam.check_console_user_mfa(ROWS, NOW)
    assert status_of(f, "bob-ops") == Status.FAIL
    assert status_of(f, "alice-dev") == Status.PASS
    assert all(x.resource != "svc-batch" for x in f)  # 콘솔 로그인 없는 계정은 대상 아님


def test_access_key_age():
    f = iam.check_access_key_age(ROWS, NOW)
    assert status_of(f, "svc-batch/key1") == Status.FAIL  # 263일
    assert status_of(f, "alice-dev/key1") == Status.PASS  # 63일


def test_unused_credentials():
    f = iam.check_unused_credentials(ROWS, NOW)
    flagged = {x.resource for x in f if x.status == Status.FAIL}
    assert flagged == {"svc-batch/key1", "carol-left/password"}


def test_leavers():
    with open(FX / "hr_roster.csv", encoding="utf-8") as fh:
        roster = list(csv.DictReader(fh))
    f = iam.check_leavers(ROWS, roster)
    assert status_of(f, "carol-left") == Status.FAIL
    assert status_of(f, "svc-batch") == Status.WARN
    assert status_of(f, "alice-dev") == Status.PASS


def test_leavers_without_roster_is_warn():
    assert iam.check_leavers(ROWS, None)[0].status == Status.WARN


def test_security_groups():
    groups = json.loads((FX / "security_groups.json").read_text(encoding="utf-8"))
    f = check_open_security_groups(groups)
    fails = {x.resource.split("/")[1].split("(")[0] for x in f if x.status == Status.FAIL}
    assert fails == {"sg-0adm000000000002", "sg-0all000000000004"}  # 22번 전체 허용, 모든 트래픽 허용
