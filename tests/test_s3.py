"""S3 점검. 실제 lab 계정에서 본 상태(계정 단위 차단 미설정, CloudTrail 로그 버킷)를 재현한다."""
import json

import pytest

from isms_evidence.checks.s3 import (
    check_account_public_access_block,
    check_bucket_public,
    check_bucket_tls,
    check_bucket_versioning,
    enforces_tls,
)
from isms_evidence.models import Status

ALL_ON = {"BlockPublicAcls": True, "IgnorePublicAcls": True, "BlockPublicPolicy": True, "RestrictPublicBuckets": True}
TLS_POLICY = json.dumps({"Statement": [{"Effect": "Deny", "Principal": "*", "Action": "s3:*", "Resource": "*",
                                        "Condition": {"Bool": {"aws:SecureTransport": "false"}}}]})


def test_account_pab_never_configured_is_fail():
    assert check_account_public_access_block(None)[0].status == Status.FAIL


def test_account_pab_partially_on_lists_missing():
    f = check_account_public_access_block({**ALL_ON, "RestrictPublicBuckets": False})[0]
    assert f.status == Status.FAIL and "RestrictPublicBuckets" in f.detail


def test_account_pab_all_on_is_pass():
    assert check_account_public_access_block(ALL_ON)[0].status == Status.PASS


def test_public_policy_is_fail_even_with_account_block():
    b = [{"Name": "leak", "PublicAccessBlock": None, "PolicyIsPublic": True}]
    assert check_bucket_public(b, ALL_ON)[0].status == Status.FAIL


def test_bucket_block_off_is_protected_by_account_block():
    b = [{"Name": "old", "PublicAccessBlock": None, "PolicyIsPublic": False}]
    assert check_bucket_public(b, None)[0].status == Status.FAIL
    assert check_bucket_public(b, ALL_ON)[0].status == Status.PASS


def test_tls_policy_detection():
    assert enforces_tls(TLS_POLICY)
    assert not enforces_tls(None)
    allow_only = json.dumps({"Statement": [{"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject"}]})
    assert not enforces_tls(allow_only)
    # CloudTrail 로그 버킷 정책처럼 Statement 가 여러 개여도 Deny 문을 찾아야 한다
    mixed = json.dumps({"Statement": [json.loads(allow_only)["Statement"][0], json.loads(TLS_POLICY)["Statement"][0]]})
    assert enforces_tls(mixed)


def test_tls_and_versioning_per_bucket():
    buckets = [{"Name": "evidence", "Policy": TLS_POLICY, "Versioning": "Enabled"},
               {"Name": "cloudtrail-logs", "Policy": None, "Versioning": None},
               {"Name": "paused", "Policy": None, "Versioning": "Suspended"}]
    assert [f.status for f in check_bucket_tls(buckets)] == [Status.PASS, Status.FAIL, Status.FAIL]
    v = check_bucket_versioning(buckets)
    assert [f.status for f in v] == [Status.PASS, Status.FAIL, Status.FAIL]
    assert "일시 중지" in v[2].detail


def test_upload_puts_manifest_last(tmp_path):
    """manifest.json 을 마지막에 올려야 '업로드 완료' 판단 기준이 된다."""
    pytest.importorskip("boto3")  # collectors 는 boto3 를 쓰므로, 없는 환경에서는 건너뛴다 (CI 에는 설치됨)
    from isms_evidence import collectors

    (tmp_path / "raw").mkdir()
    for name in ("manifest.json", "report.md", "raw/a.csv"):
        (tmp_path / name).write_text("x", encoding="utf-8")
    calls = []

    class FakeS3:
        def upload_file(self, path, bucket, key):
            calls.append((bucket, key))

    class FakeSession:
        def client(self, name, **kw):
            return FakeS3()

    dest, n = collectors.upload_package(FakeSession(), tmp_path, "s3://bkt/scans/")
    assert n == 3 and dest == f"s3://bkt/scans/{tmp_path.name}/"
    assert calls[-1] == ("bkt", f"scans/{tmp_path.name}/manifest.json")
    assert ("bkt", f"scans/{tmp_path.name}/raw/a.csv") in calls
