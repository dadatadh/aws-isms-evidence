"""계정 단위 설정 점검 (IAM-07, IAM-08, LOG-01) 과 점검 데이터 최신성 (DATA-01)."""
from __future__ import annotations

from datetime import datetime

from isms_evidence.models import Finding, Status

ROOT = "<root_account>"

ADMIN_POLICY_ARN = "arn:aws:iam::aws:policy/AdministratorAccess"


def check_admin_direct(users: list[dict]) -> list[Finding]:
    """IAM-07: 관리자 권한을 사용자에게 '직접' 붙였는지.

    users 예시: [{"UserName": "admin-park", "AttachedPolicies": [{"PolicyArn": ...}], "Groups": ["lab-ops"]}]
    권한은 그룹(직무)에 붙이고 사용자는 그룹에 넣는 것이 원칙이다.
    사용자에게 직접 붙인 관리자 권한은 검토 대상에서 빠지기 쉽고, 퇴사·이동 때 회수가 누락된다.
    """
    out = []
    for u in users:
        direct = [p["PolicyArn"] for p in u.get("AttachedPolicies", [])]
        if ADMIN_POLICY_ARN in direct:
            out.append(Finding("IAM-07", Status.FAIL, u["UserName"], "AdministratorAccess 를 사용자에게 직접 부여"))
        else:
            out.append(Finding("IAM-07", Status.PASS, u["UserName"], "사용자 직접 관리자 권한 없음"))
    return out or [Finding("IAM-07", Status.PASS, "-", "IAM 사용자 없음")]


def check_password_policy(policy: dict | None) -> list[Finding]:
    """IAM-08: 계정 비밀번호 정책.

    기준(KISA 가이드 관행): 3종류 이상 조합 시 8자 이상, 최근 비밀번호 재사용 금지, 90일 이내 변경.
    policy 는 iam.get_account_password_policy()['PasswordPolicy'], 정책이 없으면 None.
    """
    if policy is None:
        return [Finding("IAM-08", Status.FAIL, "account", "비밀번호 정책이 설정되지 않음 (AWS 기본값만 적용)")]
    problems = []
    if policy.get("MinimumPasswordLength", 0) < 8:
        problems.append(f"최소 길이 {policy.get('MinimumPasswordLength', 0)}자 (<8)")
    kinds = sum(bool(policy.get(k)) for k in
                ("RequireUppercaseCharacters", "RequireLowercaseCharacters", "RequireNumbers", "RequireSymbols"))
    if kinds < 3:
        problems.append(f"문자 종류 {kinds}가지 요구 (<3)")
    if not policy.get("PasswordReusePrevention"):
        problems.append("재사용 금지 미설정")
    max_age = policy.get("MaxPasswordAge")
    if not max_age or max_age > 90:
        problems.append(f"변경 주기 {max_age or '없음'} (>90일)")
    if problems:
        return [Finding("IAM-08", Status.FAIL, "account", "; ".join(problems))]
    summary = (f"최소 {policy['MinimumPasswordLength']}자·{kinds}종류·"
               f"재사용 금지 {policy['PasswordReusePrevention']}개·{max_age}일 변경")
    return [Finding("IAM-08", Status.PASS, "account", summary)]


def management_event_scope(trail: dict) -> set[str]:
    """트레일이 기록하는 관리 이벤트의 범위: {"읽기", "쓰기"} 중 해당하는 것.

    CloudTrail 은 기본(classic) 선택기와 고급(advanced) 선택기 중 하나를 쓴다.
    고급 선택기의 이름(Name)은 사용자가 바꿀 수 있으므로 이름이 아니라 조건(FieldSelectors)으로 판단한다.
    """
    scope: set[str] = set()
    for sel in trail.get("EventSelectors") or []:
        if sel.get("IncludeManagementEvents"):
            scope |= {"ReadOnly": {"읽기"}, "WriteOnly": {"쓰기"}}.get(sel.get("ReadWriteType"), {"읽기", "쓰기"})
    for sel in trail.get("AdvancedEventSelectors") or []:
        fields = {f["Field"]: f for f in sel.get("FieldSelectors", [])}
        if "Management" not in fields.get("eventCategory", {}).get("Equals", []):
            continue
        read_only = fields.get("readOnly", {}).get("Equals")
        if not read_only:
            scope |= {"읽기", "쓰기"}
        else:
            scope |= {"읽기" if v == "true" else "쓰기" for v in read_only}
    return scope


def check_cloudtrail(trails: list[dict]) -> list[Finding]:
    """LOG-01: 모든 리전의 관리 이벤트(누가 무엇을 바꿨나)를 기록하는 CloudTrail 이 켜져 있는지.

    켜져 있어도 이벤트 선택기 설정에 따라 관리 이벤트가 빠질 수 있어 기록 범위까지 본다.
    읽기·쓰기 모두 기록 → 양호 / 일부만 기록 → 확인 필요 / 기록 안 함 → 취약.
    trails: describe_trails + get_trail_status 의 IsLogging + get_event_selectors 결과를 합친 것.
    """
    if not trails:
        return [Finding("LOG-01", Status.FAIL, "account", "CloudTrail 트레일 없음 - 관리 작업 감사 로그가 남지 않음")]
    good = [t for t in trails if t.get("IsMultiRegionTrail") and t.get("IsLogging")]
    if not good:
        detail = "; ".join(f"{t['Name']}: 멀티리전={t.get('IsMultiRegionTrail')}, 기록중={t.get('IsLogging')}"
                           for t in trails)
        return [Finding("LOG-01", Status.FAIL, "account", f"전체 리전을 기록하는 활성 트레일 없음 ({detail})")]

    names = ", ".join(t["Name"] for t in good)
    scope = set().union(*(management_event_scope(t) for t in good))
    if scope == {"읽기", "쓰기"}:
        return [Finding("LOG-01", Status.PASS, names, "전체 리전 기록 중, 관리 이벤트 읽기·쓰기 모두 기록")]
    unknown = [f"{t['Name']}: {t['SelectorError']}" for t in good if t.get("SelectorError")]
    if unknown:
        return [Finding("LOG-01", Status.ERROR, names, f"관리 이벤트 기록 범위 조회 불가 - {'; '.join(unknown)}")]
    if scope:
        return [Finding("LOG-01", Status.WARN, names, f"관리 이벤트 중 {next(iter(scope))}만 기록 - 의도한 설정인지 확인")]
    return [Finding("LOG-01", Status.FAIL, names, "트레일은 켜져 있으나 관리 이벤트를 기록하지 않음")]


def check_report_freshness(report_users: list[str], live_users: list[str],
                           generated_at: datetime | None, now: datetime) -> list[Finding]:
    """DATA-01: Credential Report 가 지금 계정 상태와 맞는지.

    Credential Report 는 최대 4시간 동안 같은 보고서를 재사용한다. 조치 직후 점검하면
    이미 삭제한 사용자가 남아 '아직 취약'으로 나오거나, 새로 만든 사용자가 빠질 수 있다.
    실시간 API(ListUsers) 결과와 대조해 어긋나면 WARN 으로 알린다.
    """
    age = ""
    if generated_at is not None:
        minutes = int((now - generated_at).total_seconds() // 60)
        age = f" (보고서 생성 {minutes // 60}시간 {minutes % 60}분 전)"
    report, live = set(report_users) - {ROOT}, set(live_users)
    out = []
    if gone := sorted(report - live):
        out.append(Finding("DATA-01", Status.WARN, ", ".join(gone),
                           f"보고서에는 있으나 이미 삭제된 사용자{age} - 이 사용자 관련 결과는 무시"))
    if new := sorted(live - report):
        out.append(Finding("DATA-01", Status.WARN, ", ".join(new),
                           f"보고서 생성 이후 새로 만든 사용자{age} - 점검에서 빠짐"))
    return out or [Finding("DATA-01", Status.PASS, "credential_report", f"실제 사용자 목록과 일치{age}")]
