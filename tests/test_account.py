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


def _trail(**selectors):
    return [{"Name": "org", "IsMultiRegionTrail": True, "IsLogging": True, **selectors}]


def _advanced(name, *extra):
    return {"Name": name, "FieldSelectors": [{"Field": "eventCategory", "Equals": ["Management"]}, *extra]}


def test_cloudtrail_all_management_events_is_pass():
    classic = [{"ReadWriteType": "All", "IncludeManagementEvents": True}]
    assert check_cloudtrail(_trail(EventSelectors=classic))[0].status == Status.PASS
    # 고급 선택기의 이름은 사용자가 바꿀 수 있으므로 이름과 무관하게 판정해야 한다
    assert check_cloudtrail(_trail(AdvancedEventSelectors=[_advanced("내가 정한 이름")]))[0].status == Status.PASS


def test_cloudtrail_partial_management_events_is_warn():
    write_only = _advanced("w", {"Field": "readOnly", "Equals": ["false"]})
    f = check_cloudtrail(_trail(AdvancedEventSelectors=[write_only]))[0]
    assert f.status == Status.WARN and "쓰기만" in f.detail
    f = check_cloudtrail(_trail(EventSelectors=[{"ReadWriteType": "ReadOnly", "IncludeManagementEvents": True}]))[0]
    assert f.status == Status.WARN and "읽기만" in f.detail


def test_cloudtrail_read_and_write_split_across_trails_is_pass():
    read = _trail(EventSelectors=[{"ReadWriteType": "ReadOnly", "IncludeManagementEvents": True}])
    write = _trail(EventSelectors=[{"ReadWriteType": "WriteOnly", "IncludeManagementEvents": True}])
    assert check_cloudtrail(read + write)[0].status == Status.PASS


def test_cloudtrail_on_but_without_management_events_is_fail():
    """v0.6 까지는 이 상태를 양호로 판정했다 (Prowler 와 비교하면서 찾은 빈틈)."""
    data_only = {"Name": "s3", "FieldSelectors": [{"Field": "eventCategory", "Equals": ["Data"]}]}
    assert check_cloudtrail(_trail(AdvancedEventSelectors=[data_only]))[0].status == Status.FAIL


def test_cloudtrail_selector_lookup_denied_is_error_not_pass():
    assert check_cloudtrail(_trail(SelectorError="AccessDenied"))[0].status == Status.ERROR


def test_blocked_regions_are_grouped_into_one_line():
    errs = {f"r{i}": "UnauthorizedOperation: SCP 명시적 거부" for i in range(16)}
    grouped = group_region_errors("NET-01", errs)
    assert len(grouped) == 1 and grouped[0].resource == "16개 리전"
