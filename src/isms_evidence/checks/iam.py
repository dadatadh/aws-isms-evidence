"""IAM Credential Report 기반 점검 (IAM-01 ~ IAM-06).

Credential Report 한 장으로 계정·MFA·키 교체·미사용 여부를 모두 판단할 수 있어
ISMS-P 2.5.x(인증 및 권한관리) 정기점검의 기본 증적으로 쓰기 좋다.
"""
from __future__ import annotations

import csv
import io
from datetime import datetime, timedelta

from isms_evidence.models import Finding, Status

ROOT = "<root_account>"
MAX_KEY_AGE_DAYS = 90
MAX_UNUSED_DAYS = 90


def parse_credential_report(raw_csv: str) -> list[dict[str, str]]:
    return list(csv.DictReader(io.StringIO(raw_csv)))


def _dt(value: str) -> datetime | None:
    """보고서의 날짜 칸에는 'N/A', 'no_information', 'not_supported' 도 들어온다."""
    if not value or value in {"N/A", "no_information", "not_supported"}:
        return None
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def _true(value: str) -> bool:
    return value.strip().lower() == "true"


def check_root_mfa(rows: list[dict], now: datetime) -> list[Finding]:
    root = next((r for r in rows if r["user"] == ROOT), None)
    if root is None:
        return [Finding("IAM-01", Status.ERROR, ROOT, "보고서에 루트 계정 행이 없습니다")]
    # 루트 액세스 중앙 관리(AWS Organizations) 계정은 루트 비밀번호 자체가 없다.
    # 일반 계정의 루트 행은 password_enabled 가 'not_supported' 로 나오고,
    # 비밀번호를 지운 계정은 'false' 로 나온다. 로그인 수단이 없으면 MFA 는 필요 없다.
    if root["password_enabled"].strip().lower() == "false":
        return [Finding("IAM-01", Status.PASS, ROOT,
                        "루트 비밀번호 없음(루트 액세스 중앙 관리) - 콘솔 로그인 불가로 MFA 대상 아님")]
    ok = _true(root["mfa_active"])
    return [Finding("IAM-01", Status.PASS if ok else Status.FAIL, ROOT,
                    "MFA 활성화됨" if ok else "루트 계정에 MFA가 없습니다")]


def check_root_access_keys(rows: list[dict], now: datetime) -> list[Finding]:
    root = next((r for r in rows if r["user"] == ROOT), None)
    if root is None:
        return [Finding("IAM-02", Status.ERROR, ROOT, "보고서에 루트 계정 행이 없습니다")]
    active = [n for n in ("1", "2") if _true(root[f"access_key_{n}_active"])]
    if active:
        return [Finding("IAM-02", Status.FAIL, ROOT, f"활성 루트 액세스 키 {len(active)}개")]
    return [Finding("IAM-02", Status.PASS, ROOT, "루트 액세스 키 없음")]


def check_console_user_mfa(rows: list[dict], now: datetime) -> list[Finding]:
    out = []
    for r in rows:
        if r["user"] == ROOT or not _true(r["password_enabled"]):
            continue
        ok = _true(r["mfa_active"])
        out.append(Finding("IAM-03", Status.PASS if ok else Status.FAIL, r["user"],
                           "콘솔 로그인 + MFA 활성화" if ok else "콘솔 로그인 가능하지만 MFA 없음"))
    if not out:
        out.append(Finding("IAM-03", Status.PASS, "-", "콘솔 로그인 가능한 IAM 사용자 없음"))
    return out


def check_access_key_age(rows: list[dict], now: datetime) -> list[Finding]:
    out = []
    limit = timedelta(days=MAX_KEY_AGE_DAYS)
    for r in rows:
        if r["user"] == ROOT:
            continue  # 루트 키는 IAM-02 에서 다룬다
        for n in ("1", "2"):
            if not _true(r[f"access_key_{n}_active"]):
                continue
            rotated = _dt(r[f"access_key_{n}_last_rotated"])
            if rotated is None:
                out.append(Finding("IAM-04", Status.WARN, f"{r['user']}/key{n}", "교체일 정보 없음"))
                continue
            age = (now - rotated).days
            status = Status.FAIL if now - rotated > limit else Status.PASS
            out.append(Finding("IAM-04", status, f"{r['user']}/key{n}", f"키 사용 기간 {age}일"))
    if not out:
        out.append(Finding("IAM-04", Status.PASS, "-", "활성 액세스 키 없음"))
    return out


def check_unused_credentials(rows: list[dict], now: datetime) -> list[Finding]:
    out = []
    limit = timedelta(days=MAX_UNUSED_DAYS)
    for r in rows:
        if r["user"] == ROOT:
            continue
        created = _dt(r["user_creation_time"])
        # 1) 비밀번호
        if _true(r["password_enabled"]):
            last = _dt(r["password_last_used"]) or created  # 한 번도 안 썼으면 생성일 기준
            if last and now - last > limit:
                out.append(Finding("IAM-05", Status.FAIL, f"{r['user']}/password",
                                   f"마지막 콘솔 로그인 후 {(now - last).days}일 경과"))
        # 2) 액세스 키
        for n in ("1", "2"):
            if not _true(r[f"access_key_{n}_active"]):
                continue
            last = _dt(r[f"access_key_{n}_last_used_date"]) or _dt(r[f"access_key_{n}_last_rotated"])
            if last and now - last > limit:
                out.append(Finding("IAM-05", Status.FAIL, f"{r['user']}/key{n}",
                                   f"마지막 사용 후 {(now - last).days}일 경과"))
    if not out:
        out.append(Finding("IAM-05", Status.PASS, "-", f"{MAX_UNUSED_DAYS}일 이상 미사용 자격증명 없음"))
    return out


def check_leavers(rows: list[dict], roster: list[dict] | None) -> list[Finding]:
    """IAM 사용자 목록을 인사 명단과 대조한다.

    roster 예시 컬럼: iam_user, employee_status(재직/휴직/퇴사), dept
    실제 인사 데이터 대신 가상 명단(tests/fixtures/hr_roster.csv)으로 시연한다.
    """
    if roster is None:
        return [Finding("IAM-06", Status.WARN, "-", "인사 명단이 주어지지 않아 대조하지 못했습니다 (--hr-roster)")]
    by_user = {p["iam_user"].strip(): p for p in roster}
    out = []
    for r in rows:
        if r["user"] == ROOT:
            continue
        p = by_user.get(r["user"])
        if p is None:
            out.append(Finding("IAM-06", Status.WARN, r["user"], "인사 명단에 없는 계정 (서비스 계정이면 소유 부서 기록 필요)"))
        elif p["employee_status"].strip() == "퇴사":
            out.append(Finding("IAM-06", Status.FAIL, r["user"], f"퇴사자 계정이 남아 있음 ({p.get('dept', '')})"))
        else:
            out.append(Finding("IAM-06", Status.PASS, r["user"], f"{p['employee_status']} ({p.get('dept', '')})"))
    return out or [Finding("IAM-06", Status.PASS, "-", "IAM 사용자 없음")]


IAM_CHECKS = [
    check_root_mfa,
    check_root_access_keys,
    check_console_user_mfa,
    check_access_key_age,
    check_unused_credentials,
]
