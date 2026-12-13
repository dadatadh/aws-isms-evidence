"""S3 점검 (S3-01 ~ S3-04).

저장 데이터 암호화(SSE)는 점검하지 않는다. 2023년 1월부터 모든 새 버킷에 SSE-S3 가 기본 적용되어
점검해도 항상 양호가 나오기 때문이다. 대신 기본값으로는 꺼져 있는 항목(계정 단위 공개 차단,
HTTPS 강제, 버전 관리)을 본다.
"""
from __future__ import annotations

import json

from isms_evidence.models import Finding, Status

PAB_KEYS = ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")


def _pab_all_on(cfg: dict | None) -> bool:
    return bool(cfg) and all(cfg.get(k) is True for k in PAB_KEYS)


def _pab_missing(cfg: dict | None) -> list[str]:
    return [k for k in PAB_KEYS if not (cfg or {}).get(k)]


def check_account_public_access_block(cfg: dict | None) -> list[Finding]:
    """S3-01: 계정 단위 퍼블릭 액세스 차단.

    버킷 하나를 실수로 공개해도 계정 단위 차단이 막아 주는 마지막 안전장치다.
    버킷 단위 차단은 2023년부터 기본으로 켜지지만, 계정 단위 차단은 기본값이 꺼짐이다.
    """
    if cfg is None:
        return [Finding("S3-01", Status.FAIL, "account", "계정 단위 퍼블릭 액세스 차단이 설정되지 않음")]
    if missing := _pab_missing(cfg):
        return [Finding("S3-01", Status.FAIL, "account", f"꺼진 항목: {', '.join(missing)}")]
    return [Finding("S3-01", Status.PASS, "account", "계정 단위 퍼블릭 액세스 차단 4개 항목 모두 켜짐")]


def check_bucket_public(buckets: list[dict], account_cfg: dict | None) -> list[Finding]:
    """S3-02: 버킷이 공개되어 있거나 공개될 수 있는 상태인지.

    - 버킷 정책이 실제로 공개(PolicyIsPublic) → 취약
    - 버킷 단위 차단이 일부 꺼져 있어도 계정 단위 차단이 모두 켜져 있으면 보호됨 → 양호
    """
    out = []
    account_on = _pab_all_on(account_cfg)
    for b in buckets:
        name = b["Name"]
        if b.get("PolicyIsPublic"):
            out.append(Finding("S3-02", Status.FAIL, name, "버킷 정책이 공개(누구나 접근 가능) 상태"))
        elif _pab_all_on(b.get("PublicAccessBlock")):
            out.append(Finding("S3-02", Status.PASS, name, "버킷 단위 퍼블릭 액세스 차단 모두 켜짐"))
        elif account_on:
            out.append(Finding("S3-02", Status.PASS, name, "버킷 단위 차단 일부 꺼짐 - 계정 단위 차단으로 보호됨"))
        else:
            missing = ", ".join(_pab_missing(b.get("PublicAccessBlock")))
            out.append(Finding("S3-02", Status.FAIL, name, f"공개 차단 꺼짐({missing}), 계정 단위 차단도 없음"))
    return out or [Finding("S3-02", Status.PASS, "-", "S3 버킷 없음")]


def _statements(policy: str | None) -> list[dict]:
    if not policy:
        return []
    st = json.loads(policy).get("Statement", [])
    return st if isinstance(st, list) else [st]


def enforces_tls(policy: str | None) -> bool:
    """버킷 정책에 '암호화되지 않은 요청(aws:SecureTransport=false)은 모두 거부' 문이 있는지."""
    for st in _statements(policy):
        if st.get("Effect") != "Deny":
            continue
        cond = st.get("Condition", {})
        flag = cond.get("Bool", {}).get("aws:SecureTransport", cond.get("BoolIfExists", {}).get("aws:SecureTransport"))
        actions = st.get("Action", [])
        actions = actions if isinstance(actions, list) else [actions]
        if str(flag).lower() == "false" and any(a in ("s3:*", "*") for a in actions):
            return True
    return False


def check_bucket_tls(buckets: list[dict]) -> list[Finding]:
    """S3-03: HTTPS 강제. 기본값으로는 HTTP 요청도 허용된다."""
    out = []
    for b in buckets:
        if enforces_tls(b.get("Policy")):
            out.append(Finding("S3-03", Status.PASS, b["Name"], "비암호화(HTTP) 요청 거부 정책 있음"))
        else:
            out.append(Finding("S3-03", Status.FAIL, b["Name"], "HTTPS 강제 정책 없음 - 비암호화 전송 허용"))
    return out or [Finding("S3-03", Status.PASS, "-", "S3 버킷 없음")]


def check_bucket_versioning(buckets: list[dict]) -> list[Finding]:
    """S3-04: 버전 관리. 실수로 삭제·덮어쓰기하거나 랜섬웨어가 암호화해도 이전 버전으로 복구할 수 있다."""
    out = []
    for b in buckets:
        state = b.get("Versioning")
        if state == "Enabled":
            out.append(Finding("S3-04", Status.PASS, b["Name"], "버전 관리 켜짐"))
        else:
            out.append(Finding("S3-04", Status.FAIL, b["Name"], f"버전 관리 {'일시 중지' if state else '꺼짐'}"))
    return out or [Finding("S3-04", Status.PASS, "-", "S3 버킷 없음")]


def check_s3(buckets: list[dict], account_cfg: dict | None) -> list[Finding]:
    return (check_account_public_access_block(account_cfg) + check_bucket_public(buckets, account_cfg)
            + check_bucket_tls(buckets) + check_bucket_versioning(buckets))
