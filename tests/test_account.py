from isms_evidence.checks.account import check_admin_direct, check_cloudtrail, check_password_policy
from isms_evidence.cli import group_region_errors
from isms_evidence.models import Status

ADMIN = {"PolicyName": "AdministratorAccess", "PolicyArn": "arn:aws:iam::aws:policy/AdministratorAccess"}


def test_admin_attached_directly_is_fail():
    users = [{"UserName": "admin-park", "AttachedPolicies": [ADMIN], "Groups": []},
             {"UserName": "dev-kim", "AttachedPolicies": [], "Groups": ["lab-developers"]}]
    result = {f.resource: f.status for f in check_admin_direct(users)}
    assert result == {"admin-park": Status.FAIL, "dev-kim": Status.PASS}


def test_no_password_policy_is_fail():
    assert check_password_policy(None)[0].status == Status.FAIL


def test_weak_password_policy_lists_every_problem():
    f = check_password_policy({"MinimumPasswordLength": 6, "RequireNumbers": True})[0]
    assert f.status == Status.FAIL
    for word in ("최소 길이", "문자 종류", "재사용", "변경 주기"):
        assert word in f.detail


def test_good_password_policy_is_pass():
    policy = {"MinimumPasswordLength": 10, "RequireUppercaseCharacters": True, "RequireLowercaseCharacters": True,
              "RequireNumbers": True, "RequireSymbols": False, "PasswordReusePrevention": 5, "MaxPasswordAge": 90}
    assert check_password_policy(policy)[0].status == Status.PASS


def test_cloudtrail_missing_or_single_region_is_fail():
    assert check_cloudtrail([])[0].status == Status.FAIL
    single = [{"Name": "t1", "IsMultiRegionTrail": False, "IsLogging": True}]
    assert check_cloudtrail(single)[0].status == Status.FAIL
    stopped = [{"Name": "t2", "IsMultiRegionTrail": True, "IsLogging": False}]
    assert check_cloudtrail(stopped)[0].status == Status.FAIL


def test_cloudtrail_multi_region_logging_is_pass():
    ok = [{"Name": "org", "IsMultiRegionTrail": True, "IsLogging": True}]
    assert check_cloudtrail(ok)[0].status == Status.PASS


def test_blocked_regions_are_grouped_into_one_line():
    errs = {f"r{i}": "UnauthorizedOperation: SCP 명시적 거부" for i in range(16)}
    grouped = group_region_errors("NET-01", errs)
    assert len(grouped) == 1 and grouped[0].resource == "16개 리전"
