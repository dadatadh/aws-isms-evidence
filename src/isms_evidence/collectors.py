"""AWS에서 데이터를 가져오는 부분. boto3 는 여기서만 쓴다.

필요한 권한은 모두 읽기 전용이다 (AWS 관리형 정책 SecurityAudit 로 충분).
  - sts:GetCallerIdentity
  - iam:GenerateCredentialReport, iam:GetCredentialReport
  - ec2:DescribeRegions, ec2:DescribeSecurityGroups
이 API 호출 자체에는 요금이 붙지 않는다.
"""
from __future__ import annotations

import time

import boto3
from botocore.exceptions import ClientError


def caller_identity(session: boto3.Session) -> dict:
    ident = session.client("sts").get_caller_identity()
    return {"Account": ident["Account"], "Arn": ident["Arn"]}


def credential_report(session: boto3.Session, timeout_s: int = 60) -> str:
    iam = session.client("iam")
    deadline = time.time() + timeout_s
    while iam.generate_credential_report()["State"] != "COMPLETE":
        if time.time() > deadline:
            raise TimeoutError("Credential Report 생성이 끝나지 않았습니다")
        time.sleep(2)
    return iam.get_credential_report()["Content"].decode("utf-8")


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
            err = e.response.get("Error", {})
            errors[region] = f"{err.get('Code', 'Error')}: {err.get('Message', '')[:200]}"
    return out, errors


def enabled_regions(session: boto3.Session) -> list[str]:
    ec2 = session.client("ec2", region_name=session.region_name or "ap-northeast-2")
    return sorted(r["RegionName"] for r in ec2.describe_regions()["Regions"])
