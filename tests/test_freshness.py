"""v0.4: Credential Report 캐시(최대 4시간) 때문에 생기는 오판을 잡는지 확인한다.

실제로 겪은 상황: 12/6 조치 직후 재점검에서, 이미 삭제한 carol-left 가
보고서에 남아 '퇴사자 계정 존재(취약)'로 나왔다.
"""
from datetime import datetime, timedelta, timezone

from isms_evidence.checks.account import check_report_freshness
from isms_evidence.models import Status
from isms_evidence.report import render_markdown

NOW = datetime(2026, 12, 6, 4, 28, tzinfo=timezone.utc)
GENERATED = NOW - timedelta(minutes=51)


def test_deleted_user_still_in_report_is_warn():
    f = check_report_freshness(["<root_account>", "dev-kim", "carol-left"], ["dev-kim"], GENERATED, NOW)
    assert [(x.status, x.resource) for x in f] == [(Status.WARN, "carol-left")]
    assert "이미 삭제" in f[0].detail and "0시간 51분 전" in f[0].detail


def test_user_created_after_report_is_warn():
    f = check_report_freshness(["<root_account>", "dev-kim"], ["dev-kim", "new-hire"], GENERATED, NOW)
    assert [(x.status, x.resource) for x in f] == [(Status.WARN, "new-hire")]


def test_matching_lists_is_pass_and_root_is_ignored():
    f = check_report_freshness(["<root_account>", "dev-kim"], ["dev-kim"], None, NOW)
    assert [x.status for x in f] == [Status.PASS]


def test_report_header_shows_generated_time():
    md = render_markdown([], {"Account": "1", "Arn": "a"}, NOW, GENERATED)
    assert "Credential Report 생성: 2026-12-06 12:37 (KST)" in md

