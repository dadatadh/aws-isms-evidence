"""AWS에서 데이터를 가져오는 부분. boto3 는 여기서만 쓴다.

필요한 권한은 모두 읽기 전용이다 (AWS 관리형 정책 SecurityAudit 로 충분).
  - sts:GetCallerIdentity
  - iam:GenerateCredentialReport, iam:GetCredentialReport, iam:ListUsers,
    iam:ListAttachedUserPolicies, iam:ListGroupsForUser, iam:GetAccountPasswordPolicy
  - ec2:DescribeRegions, ec2:DescribeSecurityGroups
  - cloudtrail:DescribeTrails, cloudtrail:GetTrailStatus, cloudtrail:GetEventSelectors
  - s3:ListAllMyBuckets, s3:GetBucketLocation, s3:GetBucketPublicAccessBlock, s3:GetBucketPolicy,
    s3:GetBucketPolicyStatus, s3:GetBucketVersioning, s3:GetAccountPublicAccessBlock
이 API 호출 자체에는 요금이 붙지 않는다.

예외: --upload 를 쓰면 증적 버킷에 s3:PutObject 권한이 추가로 필요하다 (그 버킷 한정으로만 부여).
"""
from __future__ import annotations

import time
from datetime import datetime

import boto3
from botocore.exceptions import ClientError


def short_error(e: ClientError) -> str:
    """오류 원문은 길고 세션 ID 같은 식별 정보가 들어 있어 리포트용으로 줄인다. 원문은 raw/errors.json 에 남긴다."""
    err = e.response.get("Error", {})
    code, msg = err.get("Code", "Error"), err.get("Message", "")
    if "service control policy" in msg:
        return f"{code}: SCP 명시적 거부"
    return f"{code}: {msg[:120]}"


def caller_identity(session: boto3.Session) -> dict:
    ident = session.client("sts").get_caller_identity()
    return {"Account": ident["Account"], "Arn": ident["Arn"]}


def credential_report(session: boto3.Session, timeout_s: int = 60) -> tuple[str, datetime]:
    """(보고서 CSV, 보고서 생성 시각)을 돌려준다.

    주의: AWS는 4시간 안에 만든 보고서가 있으면 새로 만들지 않고 그것을 그대로 준다.
    그래서 조치 직후 점검하면 '이미 삭제한 사용자'가 보고서에 남아 있을 수 있다.
    생성 시각을 함께 받아 리포트에 적고, DATA-01 점검으로 실제 사용자 목록과 대조한다.
    """
    iam = session.client("iam")
    deadline = time.time() + timeout_s
    while iam.generate_credential_report()["State"] != "COMPLETE":
        if time.time() > deadline:
            raise TimeoutError("Credential Report 생성이 끝나지 않았습니다")
        time.sleep(2)
    resp = iam.get_credential_report()
    return resp["Content"].decode("utf-8"), resp["GeneratedTime"]


def users_with_policies(session: boto3.Session) -> list[dict]:
    iam = session.client("iam")
    out = []
    for page in iam.get_paginator("list_users").paginate():
        for u in page["Users"]:
            name = u["UserName"]
            attached = iam.list_attached_user_policies(UserName=name)["AttachedPolicies"]
            groups = [g["GroupName"] for g in iam.list_groups_for_user(UserName=name)["Groups"]]
            out.append({"UserName": name, "AttachedPolicies": attached, "Groups": groups})
    return out


def password_policy(session: boto3.Session) -> dict | None:
    try:
        return session.client("iam").get_account_password_policy()["PasswordPolicy"]
    except ClientError as e:
        if e.response.get("Error", {}).get("Code") == "NoSuchEntity":
            return None  # 정책이 아예 없는 상태
        raise


def trails(session: boto3.Session, region: str) -> list[dict]:
    ct = session.client("cloudtrail", region_name=region)
    out = []
    # includeShadowTrails: 다른 리전·조직(관리 계정)에서 만든 트레일도 함께 본다
    for t in ct.describe_trails(includeShadowTrails=True)["trailList"]:
        status = ct.get_trail_status(Name=t["TrailARN"])
        item = {"Name": t["Name"], "IsMultiRegionTrail": t.get("IsMultiRegionTrail"),
                "IsOrganizationTrail": t.get("IsOrganizationTrail"), "HomeRegion": t.get("HomeRegion"),
                "IsLogging": status.get("IsLogging")}
        try:
            home = session.client("cloudtrail", region_name=t.get("HomeRegion") or region)
            sel = home.get_event_selectors(TrailName=t["TrailARN"])
            item["EventSelectors"] = sel.get("EventSelectors", [])
            item["AdvancedEventSelectors"] = sel.get("AdvancedEventSelectors", [])
        except ClientError as e:  # 다른 계정이 만든 조직 트레일 등은 상세 설정 조회가 막힐 수 있다
            item["SelectorError"] = short_error(e)
        out.append(item)
    return out


def security_groups(session: boto3.Session, regions: list[str]) -> tuple[list[dict], dict[str, str]]:
    """리전별 보안그룹을 모은다.

    한 리전에서 권한이 막혀도(예: SCP 리전 제한) 전체 점검을 멈추지 않고,
    막힌 리전과 사유를 따로 돌려준다. 호출한 쪽이 이를 '점검 불가(ERROR)'로 기록한다.
    """
    out: list[dict] = []
    errors: dict[str, str] = {}
    for region in regions:
        ec2 = session.client("ec2", region_name=region)
        try:
            for page in ec2.get_paginator("describe_security_groups").paginate():
                for sg in page["SecurityGroups"]:
                    sg["Region"] = region
                    out.append(sg)
        except ClientError as e:
            errors[region] = short_error(e)
    return out, errors


def enabled_regions(session: boto3.Session) -> list[str]:
    ec2 = session.client("ec2", region_name=session.region_name or "ap-northeast-2")
    return sorted(r["RegionName"] for r in ec2.describe_regions()["Regions"])


def _error_code(e: ClientError) -> str:
    return e.response.get("Error", {}).get("Code", "")


def s3_account_public_access_block(session: boto3.Session, account_id: str) -> dict | None:
    try:
        resp = session.client("s3control").get_public_access_block(AccountId=account_id)
        return resp["PublicAccessBlockConfiguration"]
    except ClientError as e:
        if _error_code(e) == "NoSuchPublicAccessBlockConfiguration":
            return None  # 한 번도 설정하지 않은 상태 = 꺼짐
        raise


def s3_buckets(session: boto3.Session) -> tuple[list[dict], dict[str, str]]:
    """버킷별 공개 차단·정책·버전 관리 상태를 모은다. 버킷 하나가 막혀도 나머지는 계속 본다."""
    s3 = session.client("s3")
    out: list[dict] = []
    errors: dict[str, str] = {}
    for b in s3.list_buckets().get("Buckets", []):
        name = b["Name"]
        try:
            region = s3.get_bucket_location(Bucket=name).get("LocationConstraint") or "us-east-1"
            c = session.client("s3", region_name=region)  # 버킷이 있는 리전으로 물어야 한다
            item = {"Name": name, "Region": region}
            try:
                item["PublicAccessBlock"] = c.get_public_access_block(Bucket=name)["PublicAccessBlockConfiguration"]
            except ClientError as e:
                if _error_code(e) != "NoSuchPublicAccessBlockConfiguration":
                    raise
                item["PublicAccessBlock"] = None
            try:
                item["Policy"] = c.get_bucket_policy(Bucket=name)["Policy"]
                item["PolicyIsPublic"] = c.get_bucket_policy_status(Bucket=name)["PolicyStatus"]["IsPublic"]
            except ClientError as e:
                if _error_code(e) != "NoSuchBucketPolicy":
                    raise
                item["Policy"], item["PolicyIsPublic"] = None, False
            item["Versioning"] = c.get_bucket_versioning(Bucket=name).get("Status")
            out.append(item)
        except ClientError as e:
            errors[name] = short_error(e)
    return out, errors


def upload_package(session: boto3.Session, folder, s3_uri: str) -> tuple[str, int]:
    """증적 패키지를 S3 에 올린다. manifest.json 을 마지막에 올려, manifest 가 있으면 '업로드 완료'로 볼 수 있게 한다."""
    bucket, _, prefix = s3_uri.removeprefix("s3://").partition("/")
    base = f"{prefix.strip('/')}/{folder.name}" if prefix.strip("/") else folder.name
    files = sorted(p for p in folder.rglob("*") if p.is_file())
    files.sort(key=lambda p: p.name == "manifest.json")
    s3 = session.client("s3")
    for p in files:
        s3.upload_file(str(p), bucket, f"{base}/{p.relative_to(folder).as_posix()}")
    return f"s3://{bucket}/{base}/", len(files)
